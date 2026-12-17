//! Decides when a home sends a push notification for new events, and to which
//! devices. The rules are in account-sync.md.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use toxcore::types::PublicKey;

use crate::event::{Content, Event, EventId, GraphId};
use crate::fact::{Subject, Value};
use crate::protocol::{HeadsDigest, ReadMark, SessionMessage};
use crate::setting::{Mute, Scope, Setting};
use crate::store::EventStore;

/// The time a device in a session has to confirm an event. Other devices also
/// have to wait this long if the user is active somewhere else.
const CONFIRM_WITHIN: Duration = Duration::from_secs(10);

/// The user counts as active for this long after an action.
const ACTIVE: Duration = Duration::from_secs(5 * 60);

/// Pause after each push to a device. Push services only keep the last push if
/// the next one comes too soon.
const PAUSE: Duration = Duration::from_secs(5);

/// A push fails if there is no answer within this time. We ignore any answer
/// after that, so cancel the request.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(30);

/// Delay of a chat after a push. We double it for each push until it reaches the
/// longest delay for this kind of chat.
const FIRST_DELAY: Duration = Duration::from_secs(10);
const LONGEST_FRIEND_DELAY: Duration = Duration::from_secs(60);
const LONGEST_GROUP_DELAY: Duration = Duration::from_secs(15 * 60);

/// Delay of a device after a failed push. We double it for each failure.
const FIRST_RETRY: Duration = Duration::from_secs(60);
const LONGEST_RETRY: Duration = Duration::from_secs(15 * 60);

/// We don't push older events.
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum number of waiting events per chat. Previews don't have room for
/// more.
const MAX_ALERTS: usize = 128;

/// How much the user wants to hear from a chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// Nothing, e.g. because the chat is muted.
    Muted,
    /// Pushes for groups and conferences can wait longer.
    Group,
    Friend,
}

/// A push that tells `device` about `events` in `chat`. The oldest event comes
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    pub device: PublicKey,
    pub chat: GraphId,
    pub events: Vec<EventId>,
}

/// Answer of a push service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// The push service no longer knows the endpoint.
    Gone,
    /// Contains the time to wait if the push service gave one.
    Failed(Option<Duration>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// This includes files and missed calls.
    Message,
    /// A call that is still ringing.
    Call,
    /// A friend request or an invite. Reading the chat doesn't answer it.
    Request,
}

/// An event not yet confirmed by a device.
#[derive(Clone)]
struct Alert {
    event: EventId,
    /// Graph of the event. For an invite, this is the account and not the chat
    /// with the friend.
    graph: GraphId,
    rank: u64,
    kind: Kind,
    written: Instant,
    due: Instant,
    /// True if the current push contains this event.
    sending: bool,
}

/// A delay that doubles every time.
struct Delay {
    until: Option<Instant>,
    next: Duration,
}

impl Delay {
    fn new(first: Duration) -> Self {
        Self {
            until: None,
            next: first,
        }
    }

    fn start(&mut self, now: Instant, longest: Duration) {
        self.until = Some(now + self.next);
        self.next = (self.next * 2).min(longest);
    }
}

struct Chat {
    #[cfg_attr(tokstyle, tokstyle::bounded("at most MAX_ALERTS"))]
    alerts: VecDeque<Alert>,
    longest: Duration,
    messages: Delay,
    calls: Delay,
}

impl Chat {
    fn new(longest: Duration) -> Self {
        Self {
            alerts: VecDeque::new(),
            longest,
            messages: Delay::new(FIRST_DELAY),
            calls: Delay::new(FIRST_DELAY),
        }
    }

    /// Removes the pushed events after the push service accepts them.
    fn accepted(&mut self, now: Instant) {
        let (mut messages, mut calls) = (false, false);
        self.alerts.retain(|alert| {
            if alert.sending {
                match alert.kind {
                    Kind::Call => calls = true,
                    Kind::Message | Kind::Request => messages = true,
                }
            }
            !alert.sending
        });
        if messages {
            self.messages.start(now, self.longest);
        }
        if calls {
            self.calls.start(now, self.longest);
        }
    }

    /// Returns the earliest time when we can push `alert`.
    fn ready(&self, alert: &Alert) -> Instant {
        let delay = match alert.kind {
            Kind::Call => &self.calls,
            Kind::Message | Kind::Request => &self.messages,
        };
        delay.until.map_or(alert.due, |until| until.max(alert.due))
    }

    /// Makes all events wait until `time`.
    fn wait(&mut self, time: Instant) {
        for alert in &mut self.alerts {
            alert.due = alert.due.max(time);
        }
    }

    fn next(&self) -> Option<Instant> {
        self.alerts.iter().map(|alert| self.ready(alert)).min()
    }

    /// Returns the sort key of this chat if we can push it at `now`. Calls come
    /// first. After that, we choose the event with the longest wait.
    fn order(&self, now: Instant) -> Option<(bool, Instant, Instant)> {
        self.alerts
            .iter()
            .filter(|alert| self.ready(alert) <= now)
            .map(|alert| (alert.kind != Kind::Call, alert.due, alert.written))
            .min()
    }
}

/// A push without an answer from the push service.
struct Sending {
    push: Push,
    since: Instant,
}

/// A device with an endpoint.
struct Target {
    in_session: bool,
    /// The push service no longer knows the endpoint. We try it again when the
    /// device is back.
    gone: bool,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    chats: HashMap<GraphId, Chat>,
    sending: Option<Sending>,
    paused: Option<Instant>,
    retry: Delay,
}

impl Target {
    fn new(in_session: bool) -> Self {
        Self {
            in_session,
            gone: false,
            chats: HashMap::new(),
            sending: None,
            paused: None,
            retry: Delay::new(FIRST_RETRY),
        }
    }

    /// Forgets earlier failures. The endpoint may work again.
    fn try_again(&mut self) {
        self.gone = false;
        self.retry = Delay::new(FIRST_RETRY);
    }

    /// Someone looked at the chat with this `graph`.
    fn seen(&mut self, graph: &GraphId) {
        if let Some(chat) = self.chats.get_mut(graph) {
            chat.messages = Delay::new(FIRST_DELAY);
            chat.calls = Delay::new(FIRST_DELAY);
            if chat.alerts.is_empty() {
                self.chats.remove(graph);
            }
        }
    }

    fn confirm(&mut self, graph: &GraphId, has: impl Fn(&EventId) -> bool) {
        for chat in self.chats.values_mut() {
            chat.alerts
                .retain(|alert| alert.graph != *graph || !has(&alert.event));
        }
        self.seen(graph);
    }

    /// Returns true if confirming `graph` would change anything.
    fn waits_for(&self, graph: &GraphId) -> bool {
        self.chats.contains_key(graph)
            || self
                .chats
                .values()
                .flat_map(|chat| &chat.alerts)
                .any(|alert| alert.graph == *graph)
    }

    fn next(&self) -> Option<Instant> {
        if let Some(sending) = &self.sending {
            return Some(sending.since + ANSWER_WITHIN);
        }
        if self.gone {
            return None;
        }
        let first = self.chats.values().filter_map(Chat::next).min()?;
        [self.paused, self.retry.until]
            .into_iter()
            .flatten()
            .chain([first])
            .max()
    }

    fn push(&mut self, device: PublicKey, now: Instant) -> Option<Push> {
        let late = self
            .sending
            .take_if(|sending| sending.since + ANSWER_WITHIN <= now);
        if late.is_some() {
            self.failed(None, now);
        }
        for chat in self.chats.values_mut() {
            chat.alerts.retain(|alert| now < alert.written + MAX_AGE);
        }
        if self.next().is_none_or(|next| next > now) {
            return None;
        }
        let (_, graph) = self
            .chats
            .iter()
            .filter_map(|(graph, chat)| Some((chat.order(now)?, *graph)))
            .min_by_key(|(order, graph)| (*order, graph.0))?;
        let chat = self.chats.get_mut(&graph)?;
        for alert in &mut chat.alerts {
            alert.sending = true;
        }
        let push = Push {
            device,
            chat: graph,
            events: chat.alerts.iter().map(|alert| alert.event).collect(),
        };
        self.sending = Some(Sending {
            push: push.clone(),
            since: now,
        });
        Some(push)
    }

    fn sent(&mut self, push: &Push, outcome: Outcome, now: Instant) {
        let answered = self.sending.take_if(|sending| sending.push == *push);
        if answered.is_none() {
            // We gave up on this push.
            return;
        }
        match outcome {
            Outcome::Accepted => {
                self.retry = Delay::new(FIRST_RETRY);
                self.paused = Some(now + PAUSE);
                if let Some(chat) = self.chats.get_mut(&push.chat) {
                    chat.accepted(now);
                }
            }
            Outcome::Gone => self.gone = true,
            Outcome::Failed(wait) => self.failed(wait, now),
        }
    }

    fn failed(&mut self, wait: Option<Duration>, now: Instant) {
        self.paused = Some(now + PAUSE);
        self.retry.start(now, LONGEST_RETRY);
        if let Some(wait) = wait {
            // The time can be anything, but nothing waits longer than this.
            self.retry.until = Some(now + wait.min(MAX_AGE));
        }
    }
}

/// Decides which events a home pushes to the devices of `account`. This never
/// reads the clock. Homes without endpoints do almost no work here.
pub struct Alerts {
    account: PublicKey,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per device"))]
    devices: HashMap<PublicKey, Target>,
    /// The last time that the user did something on a device or in the home.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per device"))]
    used: HashMap<PublicKey, Instant>,
}

impl Alerts {
    pub fn new(account: PublicKey) -> Self {
        Self {
            account,
            devices: HashMap::new(),
            used: HashMap::new(),
        }
    }

    /// Adds a `device` that has an endpoint. Homes need to do this for all
    /// endpoints when they start. After that, `recorded` does it.
    pub fn register(&mut self, device: PublicKey, in_session: bool) {
        let device = self
            .devices
            .entry(device)
            .or_insert_with(|| Target::new(in_session));
        device.try_again();
        // The current push uses the old endpoint.
        device.sending = None;
    }

    pub fn session_started(&mut self, device: &PublicKey, now: Instant) {
        if let Some(device) = self.devices.get_mut(device) {
            device.in_session = true;
            device.try_again();
            // It's about to get all events.
            for chat in device.chats.values_mut() {
                chat.wait(now + CONFIRM_WITHIN);
            }
        }
    }

    pub fn session_ended(&mut self, device: &PublicKey) {
        if let Some(device) = self.devices.get_mut(device) {
            device.in_session = false;
        }
    }

    /// Notes that the user did something on the device `who`, or in the home if
    /// `who` is the account. We only need this for things that don't write
    /// events.
    pub fn used(&mut self, who: PublicKey, now: Instant) {
        self.used.insert(who, now);
    }

    /// Takes in a new event `id` from `store`. `priority` is that of the chat
    /// with the event. For invites, that's the chat with the friend.
    pub fn recorded(&mut self, store: &EventStore, id: &EventId, priority: Priority, now: Instant) {
        let Some(event) = store.get(id) else {
            return;
        };
        if by_user(&event.content) {
            self.used(event.author, now);
        }
        let alert = |kind| Alert {
            event: *id,
            graph: event.graph,
            rank: event.rank,
            kind,
            written: now,
            due: now,
            sending: false,
        };
        match &event.content {
            Content::Received { .. }
            | Content::ReceivedPrivately { .. }
            | Content::File { incoming: true, .. } => {
                self.add(event.graph, priority, alert(Kind::Message));
            }
            Content::Call { incoming: true, .. } => {
                self.add(event.graph, priority, alert(Kind::Call));
            }
            Content::FriendRequest { .. } => {
                self.add(event.graph, Priority::Group, alert(Kind::Request));
            }
            Content::ChatInvite { from, .. } if priority != Priority::Muted => {
                let chat = GraphId::friend(&self.account, from);
                self.add(chat, Priority::Friend, alert(Kind::Request));
            }
            Content::CallEnded {
                call,
                duration: None,
                declined: false,
            } => self.missed(call, id, event.rank),
            Content::CallEnded { call, .. } => self.answered(call),
            Content::AnswerInvite { invite, .. } => self.answered(invite),
            Content::WantFriend { pk, .. } => self.friend_answered(store, pk),
            Content::UnwantFriend { pk } => {
                self.friend_answered(store, pk);
                self.silence(&GraphId::friend(&self.account, pk));
            }
            Content::ReadUpTo { graph, rank, .. } => self.read(graph, *rank, now),
            Content::Setting {
                scope: Scope::Conversation(graph),
                setting,
            } if mutes(setting.value(), event.time) => self.silence(graph),
            Content::Fact {
                subject: Subject::Chat(chat),
                value: Value::Joined(false),
            }
            | Content::Want {
                subject: Subject::Chat(chat),
                value: Value::Joined(false),
            } => self.silence(&chat.graph()),
            Content::PushEndpoint { device, url, .. } if url.is_empty() => {
                self.devices.remove(device);
            }
            // Devices only write this in a session.
            Content::PushEndpoint { device, .. } => self.register(*device, true),
            Content::DeviceGone { pk } => {
                self.devices.remove(pk);
                self.used.remove(pk);
            }
            Content::Send { .. }
            | Content::Sent { .. }
            | Content::Delivered { .. }
            | Content::Notice { .. }
            | Content::File { .. }
            | Content::FileEnded { .. }
            | Content::FileAnswered { .. }
            | Content::Call { .. }
            | Content::SendPrivately { .. }
            | Content::PeerJoined { .. }
            | Content::PeerLeft { .. }
            | Content::PeerRenamed { .. }
            | Content::TopicSet { .. }
            | Content::TitleSet { .. }
            | Content::Moderated { .. }
            | Content::Refused { .. }
            | Content::MergeChat { .. }
            | Content::RelayBot { .. }
            | Content::Fact { .. }
            | Content::Want { .. }
            | Content::ChatInvite { .. }
            | Content::InviteJoined { .. }
            | Content::Setting { .. }
            | Content::ClearSetting { .. }
            | Content::Device { .. }
            | Content::NewChat { .. }
            | Content::JoinChat { .. }
            | Content::InviteToChat { .. }
            | Content::ChatJoined { .. }
            | Content::DeviceInfo { .. }
            | Content::Unknown { .. } => {}
        }
    }

    /// Processes a message from a `device` in a session. `Heads` confirm these
    /// events and all their ancestors. An equal digest in a `Summary` confirms
    /// all events in that graph.
    pub fn received(&mut self, store: &EventStore, device: &PublicKey, message: &SessionMessage) {
        let Some(device) = self.devices.get_mut(device) else {
            return;
        };
        match message {
            SessionMessage::Heads { graph, heads } => {
                device.confirm(graph, |event| store.reaches(heads, event));
            }
            SessionMessage::Summary(theirs) => {
                for (graph, digest) in theirs {
                    if device.waits_for(graph) && HeadsDigest::of(store.heads_of(graph)) == *digest
                    {
                        device.confirm(graph, |_| true);
                    }
                }
            }
            SessionMessage::Hello { .. }
            | SessionMessage::Want(_)
            | SessionMessage::Events(_)
            | SessionMessage::History { .. }
            | SessionMessage::WantBlob(_)
            | SessionMessage::NoBlob(_)
            | SessionMessage::Facts { .. }
            | SessionMessage::Call { .. }
            | SessionMessage::Read(_)
            | SessionMessage::Unknown { .. } => {}
        }
    }

    /// Notes that the user on `who` advanced read marks via `SessionMessage::Read`.
    pub fn marked_read(&mut self, who: PublicKey, marks: &[ReadMark], now: Instant) {
        if marks.is_empty() {
            return;
        }
        self.used(who, now);
        for mark in marks {
            self.read(&mark.graph, mark.rank, now);
        }
    }

    /// Notes that the user answered or declined the call `event`. Homes only
    /// write an event about this when the call ends.
    pub fn answered(&mut self, event: &EventId) {
        self.remove(|alert| alert.event == *event);
    }

    /// Returns the pushes to send now, at most one per device. Pass the answers
    /// to `sent`.
    pub fn due(&mut self, now: Instant) -> Vec<Push> {
        self.devices
            .iter_mut()
            .filter_map(|(key, device)| device.push(*key, now))
            .collect()
    }

    /// Returns the time to call `due` again, or `None` if nothing is waiting.
    pub fn next(&self) -> Option<Instant> {
        self.devices.values().filter_map(Target::next).min()
    }

    pub fn sent(&mut self, push: &Push, outcome: Outcome, now: Instant) {
        if let Some(device) = self.devices.get_mut(&push.device) {
            device.sent(push, outcome, now);
        }
    }

    fn add(&mut self, chat: GraphId, priority: Priority, alert: Alert) {
        let longest = match priority {
            Priority::Muted => return,
            Priority::Group => LONGEST_GROUP_DELAY,
            Priority::Friend => LONGEST_FRIEND_DELAY,
        };
        let now = alert.written;
        for (key, device) in &mut self.devices {
            let elsewhere = self
                .used
                .iter()
                .any(|(who, used)| who != key && now <= *used + ACTIVE);
            let mut alert = alert.clone();
            if device.in_session || elsewhere {
                alert.due = now + CONFIRM_WITHIN;
            }
            let chat = device
                .chats
                .entry(chat)
                .or_insert_with(|| Chat::new(longest));
            if chat.alerts.len() == MAX_ALERTS {
                chat.alerts.pop_front();
            }
            chat.alerts.push_back(alert);
        }
    }

    fn remove(&mut self, done: impl Fn(&Alert) -> bool) {
        for device in self.devices.values_mut() {
            for chat in device.chats.values_mut() {
                chat.alerts.retain(|alert| !done(alert));
            }
        }
    }

    fn friend_answered(&mut self, store: &EventStore, friend: &PublicKey) {
        self.remove(|alert| {
            alert.kind == Kind::Request
                && matches!(
                    store.get(&alert.event),
                    Some(Event {
                        content: Content::FriendRequest { pk, .. },
                        ..
                    }) if pk == friend
                )
        });
    }

    /// Turns a `call` into a missed call after the friend gives up. The event
    /// `ended` replaces it.
    fn missed(&mut self, call: &EventId, ended: &EventId, rank: u64) {
        for device in self.devices.values_mut() {
            for alert in device.chats.values_mut().flat_map(|chat| &mut chat.alerts) {
                if alert.event == *call {
                    alert.event = *ended;
                    alert.rank = rank;
                    alert.kind = Kind::Message;
                }
            }
        }
    }

    fn read(&mut self, graph: &GraphId, rank: u64, now: Instant) {
        for device in self.devices.values_mut() {
            if let Some(chat) = device.chats.get_mut(graph) {
                chat.alerts
                    .retain(|alert| alert.kind == Kind::Request || alert.rank > rank);
                // The user is probably still reading.
                chat.wait(now + CONFIRM_WITHIN);
            }
            device.seen(graph);
        }
    }

    /// The user doesn't want to hear about this chat any more.
    fn silence(&mut self, chat: &GraphId) {
        for device in self.devices.values_mut() {
            device.chats.remove(chat);
        }
    }
}

/// Returns true if the user caused this event. A device can write events like
/// `FileAnswered` without the user.
fn by_user(content: &Content) -> bool {
    matches!(
        content,
        Content::Send { .. }
            | Content::SendPrivately { .. }
            | Content::File {
                incoming: false,
                ..
            }
            | Content::WantFriend { .. }
            | Content::UnwantFriend { .. }
            | Content::ReadUpTo { .. }
            | Content::MergeChat { .. }
            | Content::RelayBot { .. }
            | Content::Want { .. }
            | Content::AnswerInvite { .. }
            | Content::Setting { .. }
            | Content::ClearSetting { .. }
            | Content::NewChat { .. }
            | Content::JoinChat { .. }
            | Content::InviteToChat { .. }
    )
}

/// Returns true if `setting` mutes a chat at the `time` when it was written.
fn mutes(setting: &Setting, time: i64) -> bool {
    match setting {
        Setting::Mute(Mute { until, .. }) => {
            until.is_none_or(|until| i128::from(until) > i128::from(time))
        }
        Setting::PictureFormat(_) | Setting::Unknown { .. } => false,
    }
}
