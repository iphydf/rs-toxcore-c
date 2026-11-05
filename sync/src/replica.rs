//! Copy of an account on a device. The home device runs the account on Tox. The
//! copy is the event store of the device, which the caller keeps.

use std::collections::{BTreeSet, HashMap, HashSet};

use toxcore::types::PublicKey;

use crate::event::{Content, EventId, GraphId};
use crate::fact::Facts;
use crate::protocol::{Features, SessionMessage};
use crate::session;
use crate::store::EventStore;

/// Conversations start from their latest events; older ones are asked for
/// when wanted.
pub const HISTORY_PAGE: u64 = 50;

pub struct Replica {
    device: PublicKey,
    account: GraphId,
    session: bool,
    // Conversations with a request for the latest page in this session.
    paged: HashSet<GraphId>,
    // The home is still answering us about these graphs. Each has the event
    // that ends its answers.
    asking: HashMap<GraphId, EventId>,
    // Events we asked the ancestors of in this session.
    below: HashSet<EventId>,
    // We asked for these parents by ID in this session.
    wanted: HashSet<EventId>,
    live: Facts,
}

impl Replica {
    pub fn new(device: PublicKey, home: &PublicKey) -> Self {
        Self {
            device,
            account: GraphId::account(home),
            session: false,
            paged: HashSet::new(),
            asking: HashMap::new(),
            below: HashSet::new(),
            wanted: HashSet::new(),
            live: Facts::default(),
        }
    }

    /// Returns true if the home is syncing with this device now.
    pub fn in_session(&self) -> bool {
        self.session
    }

    pub fn live(&self) -> &Facts {
        &self.live
    }

    pub fn hello() -> SessionMessage {
        SessionMessage::hello(Features::ACCOUNT_SYNC)
    }

    pub fn offline(&mut self) {
        self.session = false;
        self.forget();
    }

    /// Forgets what we asked the home. A new session starts with this.
    fn forget(&mut self) {
        self.paged.clear();
        self.asking.clear();
        self.below.clear();
        self.wanted.clear();
    }

    /// Asks for the page before the oldest events we have of a conversation.
    /// The answer comes as `Events`. Returns nothing outside a session, once we
    /// have the whole conversation, or while the home is still answering us
    /// about the conversation. Also nothing if the last page we asked for
    /// brought no older events.
    #[cfg_attr(tokstyle, tokstyle::pure)]
    pub fn older(&mut self, store: &EventStore, graph: GraphId) -> Vec<SessionMessage> {
        let before: Vec<EventId> = store
            .frontier(&graph)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        if !self.session
            || self.asking.contains_key(&graph)
            || before.iter().all(|id| self.below.contains(id))
        {
            return Vec::new();
        }
        self.history(store, graph, before, HISTORY_PAGE)
    }

    /// Asks for the ancestors of `before`.
    fn history(
        &mut self,
        store: &EventStore,
        graph: GraphId,
        before: Vec<EventId>,
        limit: u64,
    ) -> Vec<SessionMessage> {
        self.below.extend(&before);
        let ask = vec![SessionMessage::History {
            graph,
            before: before.clone(),
            limit,
        }];
        self.ask(store, graph, &before, ask)
    }

    /// Asks the home about `events` of a graph with `messages`. The home
    /// answers in the order we ask. So the newest of the events, which we
    /// have, is asked for last: when it comes, the answers before it are
    /// complete. Until then nothing else is asked about the graph, because an
    /// answer may still bring it.
    fn ask(
        &mut self,
        store: &EventStore,
        graph: GraphId,
        events: &[EventId],
        mut messages: Vec<SessionMessage>,
    ) -> Vec<SessionMessage> {
        let newest = events
            .iter()
            .filter_map(|id| store.get(id).map(|event| (event.rank, *id)))
            .max();
        let Some((_, end)) = newest else {
            return Vec::new();
        };
        self.asking.insert(graph, end);
        messages.push(SessionMessage::Want(vec![end]));
        messages
    }

    /// Adds an event by this device. Also returns the messages for the home,
    /// which are none outside a session: the summaries of the next session
    /// catch up.
    #[cfg_attr(tokstyle, tokstyle::pure)]
    pub fn author(
        &mut self,
        store: &mut EventStore,
        graph: GraphId,
        time: i64,
        content: Content,
    ) -> (EventId, Vec<SessionMessage>) {
        let (id, bytes) = store.create(graph, self.device, time, content);
        let push = if self.session {
            session::batches([bytes])
        } else {
            Vec::new()
        };
        (id, push)
    }

    /// Returns the replies to a message from the home device, and puts its
    /// events into `store`.
    #[cfg_attr(tokstyle, tokstyle::pure)]
    pub fn received(
        &mut self,
        store: &mut EventStore,
        message: SessionMessage,
    ) -> Vec<SessionMessage> {
        if let SessionMessage::Hello { features, .. } = message {
            self.session = features.contains(Features::ACCOUNT_SYNC);
            self.forget();
            if !self.session {
                return Vec::new();
            }
            // Ask again about the gaps from before, for example after we
            // stopped in the middle of catching up. We may hold the home's
            // heads already, and then nothing else in the session would make
            // us ask.
            let mut graphs: Vec<GraphId> = store.heads().map(|(graph, _)| *graph).collect();
            graphs.sort_by_key(|graph| graph.0);
            let mut replies = vec![session::summary(store)];
            for graph in graphs {
                replies.extend(self.next(store, graph, false));
            }
            return replies;
        }
        if !self.session {
            return Vec::new();
        }
        match message {
            SessionMessage::Events(events) => self.add(store, &events),
            SessionMessage::Facts { facts, all } => {
                if all {
                    self.live = Facts::default();
                }
                self.live.update(facts);
                Vec::new()
            }
            message @ (SessionMessage::Hello { .. }
            | SessionMessage::Summary(_)
            | SessionMessage::Heads { .. }
            | SessionMessage::Want(_)
            | SessionMessage::History { .. }
            | SessionMessage::WantBlob(_)
            | SessionMessage::NoBlob(_)
            | SessionMessage::Call { .. }
            | SessionMessage::Unknown { .. }) => session::answer(store, &message),
        }
    }

    fn add(&mut self, store: &mut EventStore, events: &[Vec<u8>]) -> Vec<SessionMessage> {
        // Graphs with events in this message. These include graphs of events we
        // held already.
        let mut came = HashSet::new();
        let mut grew = HashSet::new();
        for bytes in events {
            if let Some(held) = store.get(&EventId::of(bytes)) {
                came.insert(held.graph);
            } else if let Ok(id) = store.insert(bytes)
                && let Some(event) = store.get(&id)
            {
                came.insert(event.graph);
                grew.insert(event.graph);
            }
        }
        let ended: HashSet<EventId> = events.iter().map(|bytes| EventId::of(bytes)).collect();
        self.asking.retain(|_, end| !ended.contains(end));
        let mut replies = Vec::new();
        for graph in came {
            replies.extend(self.next(store, graph, grew.contains(&graph)));
        }
        replies
    }

    /// Returns what to ask next about a graph that events came for.
    ///
    /// An event with none of its parents starts a `History`, once. The home
    /// walks back from the parents, and we have none of them. From an event
    /// with some of its parents it would walk through the ones we have again.
    /// So the missing parents of those are asked for by ID first, once, and
    /// the parents that a `History` didn't bring.
    fn next(&mut self, store: &EventStore, graph: GraphId, grown: bool) -> Vec<SessionMessage> {
        if self.asking.contains_key(&graph) {
            return Vec::new();
        }
        let Some(gap) = self.gap(store, &graph) else {
            if grown && graph != self.account && self.paged.insert(graph) {
                let heads = store.heads_of(&graph).to_vec();
                return self.history(store, graph, heads, HISTORY_PAGE);
            }
            return Vec::new();
        };
        let lacks = |id: &EventId| -> Vec<EventId> {
            store
                .get(id)
                .into_iter()
                .flat_map(|event| &event.parents)
                .filter(|parent| !store.contains(parent))
                .copied()
                .collect()
        };
        let bare = |id: &EventId| {
            store
                .get(id)
                .is_some_and(|event| !event.parents.iter().any(|parent| store.contains(parent)))
        };
        let (new, rest): (Vec<EventId>, Vec<EventId>) = gap
            .into_iter()
            .partition(|id| bare(id) && !self.below.contains(id));
        let by_id: Vec<EventId> = rest
            .into_iter()
            .filter(|id| lacks(id).iter().any(|parent| !self.wanted.contains(parent)))
            .collect();
        let parents: BTreeSet<EventId> = by_id
            .iter()
            .flat_map(lacks)
            .filter(|parent| !self.wanted.contains(parent))
            .collect();
        if parents.is_empty() {
            return self.history(store, graph, new, session::MAX_HISTORY);
        }
        self.wanted.extend(&parents);
        self.ask(store, graph, &by_id, session::want(parents))
    }

    /// Returns the events to ask for ancestors of while `graph` has a gap. For
    /// the account graph, these are all events. For a conversation, these are
    /// the events between the latest ones and the older ones held here.
    fn gap(&self, store: &EventStore, graph: &GraphId) -> Option<Vec<EventId>> {
        let oldest = if *graph == self.account {
            None
        } else {
            store.graph(graph).iter().map(|(_, e)| e.rank).min()
        };
        let gap: Vec<EventId> = store
            .frontier(graph)
            .into_iter()
            .filter(|(_, event)| oldest.is_none_or(|oldest| event.rank > oldest))
            .map(|(id, _)| id)
            .collect();
        (!gap.is_empty()).then_some(gap)
    }
}
