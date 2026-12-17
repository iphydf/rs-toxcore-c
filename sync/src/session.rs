//! The exchange that both ends of a session run. Each end sends a `Summary` and
//! answers the other `Summary` with `Heads` where they differ. Each end asks
//! with `Want` for missing heads, and answers `Want` and `History` from the
//! local store.

use std::collections::HashMap;

use crate::event::{EventId, GraphId};
use crate::fact::{Subject, Value};
use crate::protocol::{HeadsDigest, ReadMark, SessionMessage};
use crate::store::EventStore;

/// Maximum payload size per `Events` batch so live events are not delayed
/// behind large history transfers.
const MAX_EVENTS_BYTES: usize = 64 * 1024;
const MAX_WANT: usize = 64;
/// The most a `History` answer holds.
pub const MAX_HISTORY: u64 = 500;

pub fn summary(store: &EventStore) -> SessionMessage {
    SessionMessage::Summary(
        store
            .heads()
            .map(|(graph, heads)| (*graph, HeadsDigest::of(heads)))
            .collect(),
    )
}

/// Returns local `Heads` messages for every graph missing or differing in
/// `theirs`. Graphs present only on the remote peer arrive in reply to our
/// own `Summary`.
pub fn heads_for(store: &EventStore, theirs: &[(GraphId, HeadsDigest)]) -> Vec<SessionMessage> {
    let theirs: HashMap<_, _> = theirs.iter().copied().collect();
    store
        .heads()
        .filter(|(graph, heads)| theirs.get(graph) != Some(&HeadsDigest::of(heads)))
        .map(|(graph, heads)| SessionMessage::Heads {
            graph: *graph,
            heads: heads.to_vec(),
        })
        .collect()
}

pub fn want(ids: impl IntoIterator<Item = EventId>) -> Vec<SessionMessage> {
    let ids: Vec<EventId> = ids.into_iter().collect();
    ids.chunks(MAX_WANT)
        .map(|chunk| SessionMessage::Want(chunk.to_vec()))
        .collect()
}

/// Packs encoded events into `Events` messages capped at `MAX_EVENTS_BYTES`.
pub fn batches(events: impl IntoIterator<Item = Vec<u8>>) -> Vec<SessionMessage> {
    let mut messages = Vec::new();
    let mut batch: Vec<Vec<u8>> = Vec::new();
    let mut size = 0;
    for bytes in events {
        #[cfg_attr(
            tokstyle,
            expect(
                tokstyle::peer_panic,
                reason = "total byte length fits in usize because all buffers are in memory"
            )
        )]
        let total = size + bytes.len();
        if total > MAX_EVENTS_BYTES && !batch.is_empty() {
            messages.push(SessionMessage::Events(std::mem::take(&mut batch)));
            size = bytes.len();
        } else {
            size = total;
        }
        batch.push(bytes);
    }
    if !batch.is_empty() {
        messages.push(SessionMessage::Events(batch));
    }
    messages
}

/// Packs live facts into `Facts` messages capped at `MAX_EVENTS_BYTES`. When
/// `all` is true, the first message carries `all: true` (even if empty, so the
/// receiver clears prior live facts) and any following chunks carry `all: false`.
pub fn fact_batches(facts: Vec<(Subject, Value)>, all: bool) -> Vec<SessionMessage> {
    if facts.is_empty() {
        return if all {
            vec![SessionMessage::Facts {
                facts: Vec::new(),
                all: true,
            }]
        } else {
            Vec::new()
        };
    }
    let mut messages = Vec::new();
    let mut batch: Vec<(Subject, Value)> = Vec::new();
    let mut size = 0usize;
    let mut is_all = all;
    for fact in facts {
        let len = tox_proto::serialize(&fact).map_or(0, |b| b.len());
        #[cfg_attr(
            tokstyle,
            expect(
                tokstyle::peer_panic,
                reason = "total byte length fits in usize because all buffers are in memory"
            )
        )]
        let total = size + len;
        if total > MAX_EVENTS_BYTES && !batch.is_empty() {
            messages.push(SessionMessage::Facts {
                facts: std::mem::take(&mut batch),
                all: is_all,
            });
            is_all = false;
            size = len;
        } else {
            size = total;
        }
        batch.push(fact);
    }
    if !batch.is_empty() {
        messages.push(SessionMessage::Facts {
            facts: batch,
            all: is_all,
        });
    }
    messages
}

/// Packs read marks into `Read` messages capped at `MAX_EVENTS_BYTES`.
pub fn read_batches(marks: Vec<ReadMark>) -> Vec<SessionMessage> {
    if marks.is_empty() {
        return Vec::new();
    }
    let mut messages = Vec::new();
    let mut batch: Vec<ReadMark> = Vec::new();
    let mut size = 0usize;
    for mark in marks {
        let len = tox_proto::serialize(&mark).map_or(0, |b| b.len());
        #[cfg_attr(
            tokstyle,
            expect(
                tokstyle::peer_panic,
                reason = "total byte length fits in usize because all buffers are in memory"
            )
        )]
        let total = size + len;
        if total > MAX_EVENTS_BYTES && !batch.is_empty() {
            messages.push(SessionMessage::Read(std::mem::take(&mut batch)));
            size = len;
        } else {
            size = total;
        }
        batch.push(mark);
    }
    if !batch.is_empty() {
        messages.push(SessionMessage::Read(batch));
    }
    messages
}

/// Merges incoming read marks monotonically by `max (rank, event)` per graph,
/// returning the marks that strictly advanced the local map.
pub fn merge_read(
    incoming: &[ReadMark],
    current: &mut HashMap<GraphId, (u64, EventId)>,
) -> Vec<ReadMark> {
    let mut advanced = Vec::new();
    for &mark in incoming {
        let key = (mark.rank, mark.event);
        let dominated = current.get(&mark.graph).is_some_and(|&cur| key <= cur);
        if !dominated {
            current.insert(mark.graph, key);
            advanced.push(mark);
        }
    }
    advanced
}

fn events<'a>(
    store: &EventStore,
    ids: impl IntoIterator<Item = &'a EventId>,
) -> Vec<SessionMessage> {
    batches(
        ids.into_iter()
            .filter_map(|id| store.bytes(id))
            .map(<[u8]>::to_vec),
    )
}

/// Returns the replies to a message that only need the store. `Events` and
/// `Live` are for the caller, which knows what to accept.
#[cfg_attr(tokstyle, tokstyle::pure)]
pub fn answer(store: &EventStore, message: &SessionMessage) -> Vec<SessionMessage> {
    match message {
        SessionMessage::Summary(theirs) => heads_for(store, theirs),
        SessionMessage::Heads { heads, .. } => {
            want(heads.iter().copied().filter(|head| !store.contains(head)))
        }
        SessionMessage::Want(ids) => events(store, ids.iter().take(MAX_WANT)),
        SessionMessage::History {
            graph,
            before,
            limit,
        } => {
            let found = store.ancestors(before, (*limit).min(MAX_HISTORY) as usize);
            events(
                store,
                found
                    .iter()
                    .filter(|id| store.get(id).is_some_and(|e| e.graph == *graph)),
            )
        }
        SessionMessage::Hello { .. }
        | SessionMessage::Events(_)
        | SessionMessage::WantBlob(_)
        | SessionMessage::NoBlob(_)
        | SessionMessage::Facts { .. }
        | SessionMessage::Call { .. }
        | SessionMessage::Read(_)
        | SessionMessage::Unknown { .. } => Vec::new(),
    }
}
