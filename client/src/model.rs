use crate::config::{Config, SystemMessageType};
use crate::disk::Disk;
use crate::msg::{Cmd, IOAction, ToxAction};
use crate::sync::account::{AccountState, DeviceInfo};
use crate::sync::event::{BlobId, ChatId, ChatKind, Content, Event, EventId, GraphId, HeldAccount};
use crate::sync::fact::{Facts, Subject};
use crate::sync::files::{BlobTransfer, Blobs};
use crate::sync::history::{self, Recorded};
use crate::sync::mute;
use crate::sync::pairing::Pairing;
use crate::sync::previews;
use crate::sync::protocol::{Features, ReadMark, SessionMessage};
use crate::sync::push::Wake;
use crate::sync::replica::Replica;
use crate::sync::session;
use crate::sync::store::{
    EVENTS_FILE, EventStore, READ_MARKS_FILE, read_log, read_marks_load,
};
use crate::sync::wake::Alerts;
use crate::time::TimeProvider;
use crate::view::View;
use chrono::{DateTime, FixedOffset};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use toxcore::tox::{
    ConferenceNumber, ConferenceType, Connection, FriendMessageId, GroupNumber, GroupPeerNumber,
    UserStatus,
};
use toxcore::types::{
    Address, ConferenceId, FileId, FileKind, GroupChatId, GroupPrivacyState, GroupRole,
    GroupVoiceState, LogLevel, MessageType, PublicKey,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InternalMessageId(pub usize);

impl InternalMessageId {
    /// The id after this one.
    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct FriendInfo {
    pub name: String,
    pub public_key: Option<PublicKey>,
    pub status_message: String,
    pub connection: Connection,
    #[serde(skip, default)]
    pub is_typing: bool,
    /// When the friend was last online, in ms since the epoch, if Tox knows.
    #[serde(skip, default)]
    pub last_online: Option<u64>,
}

fn unnamed_friend(pk: &PublicKey) -> String {
    format!("Friend {}", crate::utils::short_key(pk))
}

/// Matches `name` as a word of a message, as in "name: hi" or "thanks, name!".
pub fn mention_pattern(name: &str) -> Option<Regex> {
    if name.is_empty() {
        return None;
    }
    Regex::new(&format!(
        r"(?i)(^|[\s@:.,!?])\b{}\b($|[\s:.,!?']|'s)",
        regex::escape(name)
    ))
    .ok()
}

impl FriendInfo {
    /// Makes a default `FriendInfo` before Tox reports the friend's name and
    /// status.
    pub fn new(pk: PublicKey, connection: Connection) -> Self {
        Self {
            name: unnamed_friend(&pk),
            public_key: Some(pk),
            status_message: String::new(),
            connection,
            is_typing: false,
            last_online: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageStatus {
    Incoming,
    Pending,
    Sending,
    /// Sent. Carries the ID of the receipt, or None if an earlier Tox instance
    /// sent it.
    Sent(Option<FriendMessageId>),
    Received,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum MessageContent {
    Text(String),
    List(Vec<String>),
    FileTransfer {
        file_id: Option<FileId>,
        name: String,
        size: u64,
        progress: f64,
        speed: String,
        is_incoming: bool,
        /// Blob of the file once the home has it. Set for files that a device
        /// sends and for finished files.
        #[serde(skip)]
        blob: Option<BlobId>,
    },
}

impl MessageContent {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            MessageContent::Text(t) => Some(t),
            MessageContent::List(_) | MessageContent::FileTransfer { .. } => None,
        }
    }

    pub fn contains(&self, s: &str) -> bool {
        match self {
            MessageContent::Text(t) => t.contains(s),
            MessageContent::List(items) => items.iter().any(|item| item.contains(s)),
            MessageContent::FileTransfer { name, .. } => name.contains(s),
        }
    }
}

pub const SYSTEM_SENDER: &str = "System";

pub const MAX_CONSOLE_MESSAGES: usize = 1000;

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub internal_id: InternalMessageId,
    pub sender: String,
    pub sender_pk: Option<PublicKey>,
    pub is_self: bool,
    pub content: MessageContent,
    pub timestamp: DateTime<FixedOffset>,
    pub status: MessageStatus,
    pub message_type: MessageType,
    pub highlighted: bool,
    /// Peer of a private message in a group. This is the receiver for messages
    /// we sent, and the sender for others.
    pub privately: Option<PublicKey>,
}

impl Message {
    pub fn is_system(&self) -> bool {
        !self.is_self && self.sender_pk.is_none() && self.sender == SYSTEM_SENDER
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerId(pub PublicKey);

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub name: String,
    pub role: Option<GroupRole>,
    pub status: UserStatus,
    pub is_ignored: bool,
    pub seen_online: bool,
}

/// Group settings as last reported by Tox.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupSettings {
    pub privacy: GroupPrivacyState,
    pub peer_limit: u16,
    /// Empty for none.
    pub password: String,
    pub topic_lock: bool,
    pub voice_state: GroupVoiceState,
    /// Our public key in this group, which differs from the Tox account key.
    pub self_pk: PublicKey,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Conversation {
    pub name: String,
    #[serde(skip, default)]
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("all history stays in memory, which is fine for now")
    )]
    pub messages: Vec<Message>,
    pub topic: Option<String>,
    #[cfg_attr(tokstyle, tokstyle::bounded("only peers in toxcore's groups"))]
    pub peers: Vec<PeerInfo>,
    pub self_role: Option<GroupRole>,
    pub self_name: Option<String>,
    pub ignored_peers: HashSet<PublicKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowId {
    Console,
    Friend(PublicKey),
    Group(GroupChatId),
    Conference(ConferenceId),
    Logs,
    Files,
}

impl From<ChatId> for WindowId {
    fn from(chat: ChatId) -> Self {
        match chat {
            ChatId::Group(id) => WindowId::Group(id),
            ChatId::Conference(id) => WindowId::Conference(id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsoleMessageType {
    Info,
    Status,
    Error,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct ConsoleMessage {
    pub msg_type: ConsoleMessageType,
    pub content: MessageContent,
    pub timestamp: DateTime<FixedOffset>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct ToxLogItem {
    pub level: LogLevel,
    pub file: String,
    pub line: u32,
    pub func: String,
    pub message: String,
    pub timestamp: DateTime<FixedOffset>,
}

/// Limit on pending items, as strangers can send friend requests from as many
/// keys as they like.
pub const MAX_PENDING_ITEMS: usize = 100;

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum PendingItem {
    FriendRequest {
        pk: PublicKey,
        message: String,
    },
    GroupInvite {
        friend: PublicKey,
        #[serde(with = "crate::utils::hex_json")]
        invite_data: Vec<u8>,
        group_name: String,
    },
    ConferenceInvite {
        friend: PublicKey,
        conference_type: ConferenceType,
        #[serde(with = "crate::utils::hex_json")]
        cookie: Vec<u8>,
    },
}

impl PendingItem {
    /// Returns true if `other` is the same friend request or chat invite.
    fn same(&self, other: &PendingItem) -> bool {
        match (self, other) {
            (
                PendingItem::FriendRequest { pk: a, .. },
                PendingItem::FriendRequest { pk: b, .. },
            ) => a == b,
            _ => self == other,
        }
    }

    /// Returns the inviting friend, the chat kind and name, and the data that
    /// Tox needs to join it.
    pub fn invite(&self) -> Option<(PublicKey, ChatKind, String, Vec<u8>)> {
        match self {
            PendingItem::FriendRequest { .. } => None,
            PendingItem::GroupInvite {
                friend,
                invite_data,
                group_name,
            } => Some((
                *friend,
                ChatKind::Group,
                group_name.clone(),
                invite_data.clone(),
            )),
            PendingItem::ConferenceInvite { friend, cookie, .. } => {
                Some((*friend, ChatKind::Conference, String::new(), cookie.clone()))
            }
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq)]
pub enum TransferStatus {
    Active,
    Paused,
    Canceled,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct FileTransferProgress {
    pub filename: String,
    pub total_size: u64,
    pub transferred: u64,
    pub is_receiving: bool,
    pub status: TransferStatus,
    #[serde(skip)]
    pub speed: f64,
    #[serde(skip, default = "Instant::now")]
    pub last_update: Instant,
    #[serde(skip)]
    pub last_transferred: u64,
    pub friend_pk: PublicKey,
}

impl FileTransferProgress {
    pub fn update_speed(&mut self, now: Instant, current_transferred: u64) {
        let duration = now.duration_since(self.last_update).as_secs_f64();
        if duration >= 0.5 {
            self.speed =
                (current_transferred.saturating_sub(self.last_transferred)) as f64 / duration;
            self.last_update = now;
            self.last_transferred = current_transferred;
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct DomainState {
    pub tox_id: Address,
    pub self_name: String,
    pub self_status_message: String,
    pub self_status_type: UserStatus,
    pub self_connection_status: Connection,

    #[serde(with = "vectorize_map")]
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub friends: HashMap<PublicKey, FriendInfo>,
    #[serde(with = "vectorize_map")]
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    pub conversations: HashMap<WindowId, Conversation>,
    pub console_messages: VecDeque<ConsoleMessage>,
    #[serde(with = "vectorize_map")]
    pub tox_logs: HashMap<LogLevel, VecDeque<ToxLogItem>>,
    pub pending_items: Vec<PendingItem>,

    pub next_internal_id: InternalMessageId,
    #[serde(with = "vectorize_map")]
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("bounded by toxcore concurrent file transfers per friend")
    )]
    pub file_transfers: HashMap<FileId, FileTransferProgress>,
}

#[derive(Default)]
pub struct SessionState {
    pub group_numbers: HashMap<GroupNumber, GroupChatId>,
    pub conference_numbers: HashMap<ConferenceNumber, ConferenceId>,
    pub group_peer_numbers: HashMap<(GroupNumber, GroupPeerNumber), PublicKey>,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per group"))]
    pub group_settings: HashMap<GroupChatId, GroupSettings>,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub friend_statuses: HashMap<PublicKey, UserStatus>,
    /// Live facts that we last sent to the devices in session.
    pub live: Facts,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per device"))]
    pub sync_sessions: HashSet<PublicKey>,
    /// Device events that wait for parent events.
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("events arrive from linked account devices")
    )]
    pub held: HashMap<EventId, crate::sync::Held>,
    /// Device events that we didn't take this session, and the events after
    /// them. We don't ask for them again.
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("events arrive from linked account devices")
    )]
    pub dropped: HashMap<EventId, PublicKey>,
    /// Friends that got a Hello from us since coming online.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub greeted: HashSet<PublicKey>,
    /// Features each online friend sent in their Hello.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub hellos: HashMap<PublicKey, Features>,
    pub pairing: Pairing,
    /// Copy of the account on a linked profile, kept in sync with the home.
    pub replica: Option<Replica>,
    /// Tox ID of a linked profile. Only the home knows it.
    pub device: Option<Address>,
    /// On a linked profile: true if the home is online, which means its live
    /// facts are current.
    pub home_online: bool,
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("bounded by toxcore concurrent file transfers per friend")
    )]
    pub blob_transfers: HashMap<BlobId, BlobTransfer>,
    /// Friends waiting for a blob in transit to another friend. Each entry has
    /// the file kind to use.
    #[cfg_attr(tokstyle, tokstyle::bounded("only requests from linked devices"))]
    pub blob_queue: VecDeque<(PublicKey, BlobId, FileKind)>,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub avatar_offers: HashMap<PublicKey, BlobId>,
    /// Device wish for a new avatar. We keep it until the blob arrives.
    pub avatar_wish: Option<BlobId>,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per friend"))]
    pub calls: HashMap<PublicKey, crate::sync::calls::Call>,
    /// A call on the microphone and speaker of this device.
    pub call: Option<crate::sync::calls::OwnCall>,
    /// Invites with chats that we are joining.
    #[cfg_attr(tokstyle, tokstyle::bounded("bounded by accepted chat invites"))]
    pub joining: HashSet<EventId>,
    /// Invites that we joined groups from.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per group"))]
    pub group_invites: HashMap<GroupChatId, EventId>,
    /// True if account changes are waiting. We record them on the next tick.
    pub account_dirty: bool,
    /// The newest event in each chat when the user last looked at it. We record
    /// these as read on the next tick.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    pub seen: HashMap<GraphId, (u64, EventId)>,
    /// Monotonic read-up-to marks per chat, persisted in `read_marks.bin` and
    /// exchanged via `SessionMessage::Read`.
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    pub read_marks: HashMap<GraphId, (u64, EventId)>,
    /// Files that are complete and being copied into blobs.
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("bounded by toxcore concurrent file transfers per friend")
    )]
    pub finishing: HashSet<FileId>,
    /// The friend that we tell that we're typing.
    pub typing: Option<Typing>,
}

/// We tell `friend` that we're typing a message to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typing {
    pub friend: PublicKey,
    /// The last change to the message.
    pub changed: Instant,
}

/// The state of a client. `V` is the view of the app.
pub struct Model<V> {
    pub domain: DomainState,
    pub ui: V,
    pub session: SessionState,
    pub config: Config,
    pub saved_config: Config,
    pub tick_count: u64,
    pub time_provider: Arc<dyn TimeProvider>,
    pub disk: Arc<dyn Disk>,
    /// The name of the machine, for the other devices of a linked account.
    /// Empty if it has none.
    pub host_name: String,
    /// The name of the app. The other devices show it after the machine name.
    pub app: &'static str,
    /// Name of the operating system. Other devices show it.
    pub os: String,
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("all history stays in memory, which is fine for now")
    )]
    pub events: EventStore,
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("all history stays in memory, which is fine for now")
    )]
    pub message_events: HashMap<(WindowId, InternalMessageId), Recorded>,
    #[cfg_attr(
        tokstyle,
        tokstyle::bounded("friends, chats, devices, and pending requests")
    )]
    pub account: AccountState,
    pub blobs: Blobs,
    /// Decides when a home sends pushes to the devices.
    pub alerts: Alerts,
}

impl DomainState {
    /// Returns the transfers sorted like the Files window shows them. The keys
    /// of that window rely on this order.
    pub fn file_transfers_listed(&self) -> Vec<(&FileId, &FileTransferProgress)> {
        let mut transfers: Vec<_> = self.file_transfers.iter().collect();
        transfers.sort_by_key(|(file_id, _)| file_id.0);
        transfers
    }

    pub fn self_public_key(&self) -> PublicKey {
        self.tox_id.public_key()
    }

    pub fn new(
        tox_id: Address,
        self_name: String,
        self_status_message: String,
        self_status_type: UserStatus,
    ) -> Self {
        Self {
            tox_id,
            self_name,
            self_status_message,
            self_status_type,
            self_connection_status: Connection::None,
            friends: HashMap::new(),
            conversations: HashMap::new(),
            console_messages: VecDeque::new(),
            tox_logs: HashMap::new(),
            pending_items: Vec::new(),
            next_internal_id: InternalMessageId(1),
            file_transfers: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GroupReconcileInfo {
    pub number: GroupNumber,
    pub chat_id: GroupChatId,
    pub name: Option<String>,
    pub role: Option<GroupRole>,
    pub self_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ConferenceReconcileInfo {
    pub number: ConferenceNumber,
    pub id: ConferenceId,
    pub title: Option<String>,
}

impl<V: View> Model<V> {
    pub fn new(domain: DomainState, saved_config: Config, runtime_config: Config, ui: V) -> Self {
        let timezone = runtime_config.timezone.clone();
        let alerts = Alerts::new(domain.self_public_key());
        Self {
            domain,
            ui,
            session: SessionState::default(),
            config: runtime_config,
            saved_config,
            tick_count: 0,
            time_provider: Arc::new(crate::time::RealTimeProvider::new(timezone.as_deref())),
            disk: Arc::new(crate::disk::RealDisk),
            host_name: String::new(),
            os: String::new(),
            app: "",
            events: EventStore::default(),
            message_events: HashMap::new(),
            account: AccountState::default(),
            blobs: Blobs::default(),
            alerts,
        }
    }

    /// Returns the author of events on this profile: the account, or on a
    /// linked profile the device.
    pub fn author(&self) -> PublicKey {
        match (self.config.home, self.session.device) {
            (Some(_), Some(device)) => device.public_key(),
            _ => self.domain.self_public_key(),
        }
    }

    /// Returns the peers that get new events: the devices in session, or on a
    /// linked profile the home.
    fn sync_peers(&self) -> Vec<PublicKey> {
        let home = self.config.home.filter(|_| {
            self.session.home_online
                && self
                    .session
                    .replica
                    .as_ref()
                    .is_some_and(Replica::in_session)
        });
        self.session
            .sync_sessions
            .iter()
            .copied()
            .chain(home)
            .collect()
    }

    pub(crate) fn persist(&mut self, records: Vec<Vec<u8>>) -> Vec<Cmd> {
        self.persist_from(records, None)
    }

    /// Same as `persist` for events from `device`. The device already has these
    /// events.
    pub(crate) fn persist_from(
        &mut self,
        records: Vec<Vec<u8>>,
        device: Option<PublicKey>,
    ) -> Vec<Cmd> {
        if records.is_empty() {
            return Vec::new();
        }
        let messages: Vec<Vec<u8>> = session::batches(records.iter().cloned())
            .iter()
            .map(SessionMessage::encode)
            .collect();
        let pushes = self
            .sync_peers()
            .into_iter()
            .filter(|peer| Some(*peer) != device)
            .flat_map(|peer| messages.iter().map(move |message| (peer, message.clone())))
            .collect();
        self.alert(&records);
        vec![Cmd::IO(IOAction::AppendEvents(records, pushes))]
    }

    /// Adds new events to the alerts. Linked profiles leave this to the home.
    fn alert(&mut self, records: &[Vec<u8>]) {
        if self.config.home.is_some() {
            return;
        }
        let now = self.time_provider.now();
        for bytes in records {
            let id = EventId::of(bytes);
            let priority = mute::priority(self, &id);
            self.alerts.recorded(&self.events, &id, priority, now);
        }
    }

    /// Returns the pushes that a home has to send now.
    pub(crate) fn pushes(&mut self) -> Vec<Cmd> {
        let now = self.time_provider.now();
        let wakes: Vec<Wake> = self
            .alerts
            .due(now)
            .into_iter()
            .filter_map(|push| {
                let endpoint = self.account.push_endpoints.get(&push.device)?.clone();
                let preview = endpoint
                    .preview
                    .then(|| previews::of(self, &push))
                    .flatten();
                Some(Wake {
                    endpoint,
                    push,
                    preview,
                })
            })
            .collect();
        if wakes.is_empty() {
            return Vec::new();
        }
        vec![Cmd::IO(IOAction::Wake(wakes))]
    }

    pub fn record_account(&mut self) -> Vec<Cmd> {
        self.session.account_dirty = false;
        let reads = self.read_changes();
        // On a linked profile, the home records the account. We only record our
        // device info in `$account` and send read marks via `SessionMessage::Read`.
        if let Some(home) = self.config.home {
            let mut cmds = self.record_in_account(self.device_info_change().into_iter().collect());
            if !reads.is_empty() {
                cmds.push(Cmd::IO(IOAction::SaveReadMarks(self.read_marks_list())));
                if let Some(replica) = &mut self.session.replica {
                    for mark in reads {
                        for msg in replica.mark_read(mark) {
                            cmds.push(Cmd::Tox(ToxAction::SyncSend(home, msg.encode())));
                        }
                    }
                }
            }
            return cmds;
        }
        let (kept, live) = crate::sync::facts::split(self);
        let contents: Vec<Content> = crate::sync::facts::changes(self, &kept)
            .into_iter()
            .chain(self.friend_changes())
            .chain(self.request_changes())
            .chain(self.invite_changes())
            .chain(self.device_changes())
            .chain(self.device_info_change())
            .collect();
        let mut cmds = self.record_in_account(contents);
        if !reads.is_empty() {
            let me = self.domain.self_public_key();
            let now = self.time_provider.now();
            self.alerts.marked_read(me, &reads, now);
            cmds.push(Cmd::IO(IOAction::SaveReadMarks(self.read_marks_list())));
            for msg in session::read_batches(reads) {
                cmds.extend(crate::sync::to_devices(
                    &self.session.sync_sessions,
                    &msg.encode(),
                ));
            }
        }
        cmds.extend(crate::sync::facts::push(self, live));
        cmds
    }

    pub fn record_in_account(&mut self, contents: Vec<Content>) -> Vec<Cmd> {
        let author = self.author();
        let graph = GraphId::account(&self.domain.self_public_key());
        let time = self.time_provider.now_local().timestamp_millis();
        let mut records = Vec::new();
        for content in contents {
            let (id, bytes) = self.events.create(graph, author, time, content.clone());
            self.account.apply(id, &content);
            records.push(bytes);
        }
        self.persist(records)
    }

    /// Returns a `DeviceInfo` event if the account doesn't describe this device
    /// as it is. A linked profile waits until it has caught up with the home.
    /// Otherwise the event can rank before an older one.
    fn device_info_change(&self) -> Option<Content> {
        if self.config.home.is_some()
            && !self
                .session
                .replica
                .as_ref()
                .is_some_and(|replica| replica.caught_up())
        {
            return None;
        }
        let device = self.author();
        // One account per client. A home knows its own name. A linked profile
        // gets the name from the home.
        let held = match self.config.home {
            None => HeldAccount {
                account: self.domain.self_public_key(),
                name: self.domain.self_name.clone(),
                home: true,
            },
            Some(home) => HeldAccount {
                account: home,
                name: self
                    .account
                    .facts
                    .name(&Subject::Account)
                    .unwrap_or_default()
                    .to_owned(),
                home: false,
            },
        };
        let info = DeviceInfo {
            app: self.app.to_owned(),
            host: self.host_name.clone(),
            os: self.os.clone(),
            accounts: vec![held],
        };
        (self.account.device_infos.get(&device) != Some(&info)).then_some(Content::DeviceInfo {
            device,
            app: info.app,
            host: info.host,
            os: info.os,
            accounts: info.accounts,
        })
    }

    fn friend_changes(&self) -> Vec<Content> {
        let mut contents = Vec::new();
        for pk in self.domain.friends.keys() {
            let known = self.account.friends.get(pk).cloned().unwrap_or_default();
            if !known.wanted {
                contents.push(Content::WantFriend {
                    pk: *pk,
                    request_message: None,
                    nospam: None,
                });
            }
        }
        for (pk, known) in &self.account.friends {
            if known.wanted && !self.domain.friends.contains_key(pk) {
                contents.push(Content::UnwantFriend { pk: *pk });
            }
        }
        contents
    }

    /// Returns `Device` and `DeviceGone` events to bring the account device
    /// list in line with the local sync config.
    pub fn device_changes(&self) -> Vec<Content> {
        let home = self.domain.self_public_key();
        let mut contents: Vec<Content> = self
            .config
            .sync_devices
            .iter()
            .filter(|pk| !self.account.devices.contains_key(pk))
            .map(|pk| Content::Device {
                pk: *pk,
                name: self
                    .domain
                    .friends
                    .get(pk)
                    .map(|info| info.name.clone())
                    .unwrap_or_default(),
            })
            .collect();
        // With other devices, we are one of the devices as well.
        let name = crate::sync::linked::device_name(self);
        if !self.config.sync_devices.is_empty() && self.account.devices.get(&home) != Some(&name) {
            contents.push(Content::Device { pk: home, name });
        }
        contents.extend(
            self.account
                .devices
                .keys()
                .filter(|pk| **pk != home && !self.config.sync_devices.contains(pk))
                .map(|pk| Content::DeviceGone { pk: *pk }),
        );
        contents
    }

    fn request_changes(&self) -> Vec<Content> {
        let pending: HashMap<PublicKey, &String> = self
            .domain
            .pending_items
            .iter()
            .filter_map(|item| match item {
                PendingItem::FriendRequest { pk, message } => Some((*pk, message)),
                PendingItem::GroupInvite { .. } | PendingItem::ConferenceInvite { .. } => None,
            })
            .filter(|(pk, _)| !self.domain.friends.contains_key(pk))
            .collect();
        let known = |pk: &PublicKey| {
            self.account
                .friends
                .get(pk)
                .and_then(|f| f.request.as_ref())
        };
        let mut contents: Vec<Content> = pending
            .iter()
            .filter(|(pk, message)| known(pk) != Some(**message))
            .map(|(pk, message)| Content::FriendRequest {
                pk: *pk,
                message: (*message).clone(),
            })
            .collect();
        // Declined: neither pending nor a friend any more.
        for (pk, friend) in &self.account.friends {
            if friend.request.is_some()
                && !pending.contains_key(pk)
                && !self.domain.friends.contains_key(pk)
            {
                contents.push(Content::UnwantFriend { pk: *pk });
            }
        }
        contents
    }

    /// Returns the invite event for `item`. This is set while the invite waits
    /// for an answer, while we join it, and after joining failed.
    pub fn invite_of(&self, item: &PendingItem) -> Option<EventId> {
        let (from, _, _, data) = item.invite()?;
        self.account
            .invites
            .iter()
            .find(|(_, invite)| invite.from == from && invite.invite == data && invite.is_open())
            .map(|(id, _)| *id)
    }

    /// Invites pending here that devices don't have.
    fn invite_changes(&self) -> Vec<Content> {
        let mut seen = HashSet::new();
        self.domain
            .pending_items
            .iter()
            .filter(|item| self.invite_of(item).is_none())
            .filter_map(PendingItem::invite)
            .filter(|(from, _, _, invite)| seen.insert((*from, invite.clone())))
            .map(|(from, kind, name, invite)| Content::ChatInvite {
                from,
                kind,
                name,
                invite,
            })
            .collect()
    }

    fn newest(&self, graph: &GraphId) -> Option<(u64, EventId)> {
        self.events
            .heads_of(graph)
            .iter()
            .filter_map(|id| self.events.get(id).map(|event| (event.rank, *id)))
            .max()
    }

    /// Returns the rank that a chat is read up to. Concurrent events of the
    /// same rank are read together.
    pub(crate) fn read_rank(&self, graph: &GraphId) -> Option<u64> {
        let legacy = self.account.read.get(graph).map(|(rank, _)| *rank);
        let live = self.session.read_marks.get(graph).map(|(rank, _)| *rank);
        legacy.into_iter().chain(live).max()
    }

    /// Returns all current monotonic read marks, sorted by graph ID.
    pub(crate) fn read_marks_list(&self) -> Vec<ReadMark> {
        let mut merged = self.session.read_marks.clone();
        let legacy: Vec<ReadMark> = self
            .account
            .read
            .iter()
            .map(|(&graph, &(rank, event))| ReadMark { graph, rank, event })
            .collect();
        let _ = session::merge_read(&legacy, &mut merged);
        let mut marks: Vec<ReadMark> = merged
            .into_iter()
            .map(|(graph, (rank, event))| ReadMark { graph, rank, event })
            .collect();
        marks.sort_by_key(|m| m.graph.0);
        marks
    }

    /// Merges the chats that the user looked at since the last call into
    /// `session.read_marks` and returns the marks that strictly advanced.
    fn read_changes(&mut self) -> Vec<ReadMark> {
        let incoming: Vec<ReadMark> = std::mem::take(&mut self.session.seen)
            .into_iter()
            .filter(|(graph, (rank, _))| self.read_rank(graph) < Some(*rank))
            .map(|(graph, (rank, event))| ReadMark { graph, rank, event })
            .collect();
        session::merge_read(&incoming, &mut self.session.read_marks)
    }

    /// Marks `window` as read after the user did something in it.
    pub fn look(&mut self, window: WindowId) {
        let now = self.time_provider.now();
        let me = self.domain.self_public_key();
        self.alerts.used(me, now);
        self.ui.read(window);
        self.ui.list_changed();
        if let Some(graph) = history::graph_of(&me, window)
            && let Some(newest) = self.newest(&graph)
        {
            self.session.seen.insert(graph, newest);
        }
    }

    /// Takes in a read marker from another device. A window it has read
    /// to the end has nothing unread here either.
    pub fn read_elsewhere(&mut self, window_id: WindowId, id: EventId, content: &Content) {
        self.account.apply(id, content);
        self.count_unread(window_id);
    }

    /// Counts the messages in `window_id` that are newer than the read marker.
    pub fn count_unread(&mut self, window_id: WindowId) {
        let me = self.domain.self_public_key();
        let Some(graph) = history::graph_of(&me, window_id) else {
            return;
        };
        if !self.domain.conversations.contains_key(&window_id) {
            return;
        }
        let unread = if self.ui.active_window() == Some(window_id) {
            0
        } else {
            history::unread(&self.events, &graph, self.read_rank(&graph))
                .map(|event| &event.content)
                .filter(|content| {
                    history::is_news(&self.events, content)
                        || (history::notice_text(content).is_some() && !self.hides(content))
                })
                .count()
        };
        self.ui.set_unread(window_id, unread);
        self.ui.list_changed();
    }

    pub fn record(&mut self, window_id: WindowId, msg: &Message) -> Vec<Cmd> {
        self.record_as(window_id, msg, None)
    }

    /// Records a message from Tox together with the original `bytes`.
    pub fn record_received(
        &mut self,
        window_id: WindowId,
        msg: &Message,
        bytes: Vec<u8>,
    ) -> Vec<Cmd> {
        self.record_as(window_id, msg, Some(bytes))
    }

    /// Returns the raw bytes recorded for `msg`, or its UTF-8 text if we didn't
    /// record any.
    pub fn tox_bytes(&self, window_id: WindowId, msg: &Message) -> Option<Vec<u8>> {
        let recorded = self.message_events.get(&(window_id, msg.internal_id));
        match recorded.and_then(|recorded| self.events.get(&recorded.id)) {
            Some(Event {
                content: Content::Send { message, .. } | Content::SendPrivately { message, .. },
                ..
            }) => Some(message.clone()),
            _ => msg.content.as_text().map(|text| text.as_bytes().to_vec()),
        }
    }

    fn record_as(
        &mut self,
        window_id: WindowId,
        msg: &Message,
        bytes: Option<Vec<u8>>,
    ) -> Vec<Cmd> {
        self.record_content(window_id, msg, || history::created(window_id, msg, bytes))
    }

    /// Records `msg`. `content` creates the event if the message is new.
    fn record_content(
        &mut self,
        window_id: WindowId,
        msg: &Message,
        content: impl FnOnce() -> Option<Content>,
    ) -> Vec<Cmd> {
        let key = (window_id, msg.internal_id);
        let writing = history::Writing {
            account: self.domain.self_public_key(),
            author: self.author(),
            time: self.time_provider.now_local().timestamp_millis(),
        };
        let (recorded, records) = history::record(
            &mut self.events,
            &writing,
            window_id,
            msg,
            self.message_events.get(&key).copied(),
            content,
        );
        if let Some(recorded) = recorded {
            self.message_events.insert(key, recorded);
        }
        self.persist(records)
    }

    fn viewer(&self, window_id: WindowId) -> history::Viewer {
        history::Viewer {
            me: self.domain.self_public_key(),
            friend: match window_id {
                WindowId::Friend(pk) => Some(pk),
                WindowId::Console
                | WindowId::Group(_)
                | WindowId::Conference(_)
                | WindowId::Logs
                | WindowId::Files => None,
            },
            offset: *self.time_provider.now_local().offset(),
            patterns: self.highlight_patterns(window_id),
        }
    }

    /// Reloads synced history for `window_id` on a linked profile. Incoming
    /// messages newer than the read marker count as unread unless `window_id`
    /// is active.
    pub fn show_history(&mut self, window_id: WindowId) {
        self.load_history(window_id);
        self.count_unread(window_id);
        self.ui.redraw(window_id);
    }

    /// Shows the history of all groups and conferences again. The config
    /// changed which notices to hide.
    pub fn show_notices_again(&mut self) {
        let chats: Vec<WindowId> = self
            .domain
            .conversations
            .keys()
            .copied()
            .filter(|id| matches!(id, WindowId::Group(_) | WindowId::Conference(_)))
            .collect();
        for window_id in chats {
            self.load_history(window_id);
            self.ui.redraw(window_id);
        }
    }

    /// Shows all messages of `window_id` from the events.
    fn load_history(&mut self, window_id: WindowId) {
        let me = self.domain.self_public_key();
        let Some(graph) = history::graph_of(&me, window_id) else {
            return;
        };
        // Keep the IDs of messages shown before. Sends and receipts find
        // messages by ID.
        let mut known: HashMap<EventId, InternalMessageId> = HashMap::new();
        self.message_events
            .retain(|&(window, internal_id), recorded| {
                if window == window_id {
                    known.insert(recorded.id, internal_id);
                }
                window != window_id
            });
        let events: Vec<_> = self
            .events
            .graph(&graph)
            .into_iter()
            .map(|(id, event)| (id, event.clone()))
            .collect();
        let viewer = self.viewer(window_id);
        let mut messages: Vec<Message> = Vec::new();
        let mut index: HashMap<EventId, usize> = HashMap::new();
        for (id, event) in events {
            let shown_before = known.get(&id).copied();
            let mut update = |target: &EventId, status: MessageStatus| {
                if let Some(&i) = index.get(target) {
                    messages[i].status = status;
                }
            };
            let message = match event.content {
                // Groups have no receipts, so mark group messages Received when
                // sent.
                Content::Sent { intent } if viewer.friend.is_some() => {
                    update(&intent, MessageStatus::Sent(None));
                    None
                }
                Content::Sent { intent } | Content::Delivered { intent } => {
                    update(&intent, MessageStatus::Received);
                    None
                }
                // Home refused to run the device event.
                content @ Content::Refused { event: refused, .. } => {
                    update(&refused, MessageStatus::Failed);
                    history::message_of(
                        &viewer,
                        shown_before.unwrap_or(self.domain.next_internal_id),
                        event.time,
                        content,
                    )
                }
                Content::FileEnded { file, ok, blob } => {
                    if let Some(&i) = index.get(&file) {
                        #[cfg_attr(
                            tokstyle,
                            expect(
                                tokstyle::peer_panic,
                                reason = "index stores push positions into an append-only messages vec"
                            )
                        )]
                        let msg = &mut messages[i];
                        msg.status = match (ok, msg.is_self) {
                            (false, _) => MessageStatus::Failed,
                            (true, true) => MessageStatus::Sent(None),
                            (true, false) => MessageStatus::Received,
                        };
                        if let MessageContent::FileTransfer {
                            progress,
                            blob: held,
                            ..
                        } = &mut msg.content
                            && ok
                        {
                            *progress = 1.0;
                            *held = blob.or(*held);
                        }
                    }
                    None
                }
                Content::CallEnded {
                    call,
                    duration,
                    declined,
                } => {
                    if let Some(&i) = index.get(&call)
                        && let Some(text) =
                            history::ended_call_text(&self.events, &call, duration, declined)
                    {
                        #[cfg_attr(
                            tokstyle,
                            expect(
                                tokstyle::peer_panic,
                                reason = "index stores push positions into an append-only messages vec"
                            )
                        )]
                        let msg = &mut messages[i];
                        msg.content = MessageContent::Text(text);
                    }
                    None
                }
                content @ (Content::Received { .. }
                | Content::Send { .. }
                | Content::Notice { .. }
                | Content::File { .. }
                | Content::FileAnswered { .. }
                | Content::Call { .. }
                | Content::ReceivedPrivately { .. }
                | Content::SendPrivately { .. }
                | Content::PeerJoined { .. }
                | Content::PeerLeft { .. }
                | Content::PeerRenamed { .. }
                | Content::TopicSet { .. }
                | Content::TitleSet { .. }
                | Content::Moderated { .. }
                | Content::WantFriend { .. }
                | Content::UnwantFriend { .. }
                | Content::ReadUpTo { .. }
                | Content::FriendRequest { .. }
                | Content::MergeChat { .. }
                | Content::RelayBot { .. }
                | Content::Fact { .. }
                | Content::Want { .. }
                | Content::ChatInvite { .. }
                | Content::AnswerInvite { .. }
                | Content::InviteJoined { .. }
                | Content::Setting { .. }
                | Content::ClearSetting { .. }
                | Content::Device { .. }
                | Content::DeviceGone { .. }
                | Content::NewChat { .. }
                | Content::JoinChat { .. }
                | Content::InviteToChat { .. }
                | Content::ChatJoined { .. }
                | Content::PushEndpoint { .. }
                | Content::DeviceInfo { .. }
                | Content::Unknown { .. }) => {
                    if self.hides(&content) {
                        None
                    } else {
                        history::message_of(
                            &viewer,
                            shown_before.unwrap_or(self.domain.next_internal_id),
                            event.time,
                            content,
                        )
                    }
                }
            };
            if let Some(message) = message {
                if shown_before.is_none() {
                    self.domain.next_internal_id = self.domain.next_internal_id.next();
                }
                index.insert(id, messages.len());
                messages.push(message);
            }
        }

        for (id, i) in index {
            #[cfg_attr(
                tokstyle,
                expect(
                    tokstyle::peer_panic,
                    reason = "index stores push positions into an append-only messages vec"
                )
            )]
            let msg = &messages[i];
            self.message_events.insert(
                (window_id, msg.internal_id),
                Recorded::new(id, window_id, msg),
            );
        }
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            conv.messages = messages;
        }
    }

    /// Returns the window of this account for `graph`.
    pub fn window_of(&self, graph: &GraphId) -> Option<WindowId> {
        let me = self.domain.self_public_key();
        self.domain
            .friends
            .keys()
            .map(|pk| WindowId::Friend(*pk))
            .chain(self.domain.conversations.keys().copied())
            .find(|window_id| history::graph_of(&me, *window_id).as_ref() == Some(graph))
    }

    /// Adds a message sent from a linked device to `window_id` as pending and
    /// returns it.
    pub fn add_device_message(&mut self, window_id: WindowId, id: EventId) -> Option<Message> {
        if !self.domain.conversations.contains_key(&window_id) {
            // Opening the window loads the message from history.
            self.ensure_window(window_id);
            let (&(_, internal_id), _) = self
                .message_events
                .iter()
                .find(|((window, _), recorded)| *window == window_id && recorded.id == id)?;
            return self
                .domain
                .conversations
                .get(&window_id)?
                .messages
                .iter()
                .find(|msg| msg.internal_id == internal_id)
                .cloned();
        }
        let event = self.events.get(&id)?.clone();
        let msg = history::message_of(
            &self.viewer(window_id),
            self.domain.next_internal_id,
            event.time,
            event.content,
        )?;
        self.domain.next_internal_id = self.domain.next_internal_id.next();
        self.message_events.insert(
            (window_id, msg.internal_id),
            Recorded::new(id, window_id, &msg),
        );
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            conv.messages.push(msg.clone());
        }
        self.ui.changed(window_id);
        Some(msg)
    }

    /// Replaces the text of the call `call` in `window_id` after it ended.
    pub fn end_call(&mut self, window_id: WindowId, call: EventId, text: String) {
        let Some(internal_id) = self
            .message_events
            .iter()
            .find(|((window, _), recorded)| *window == window_id && recorded.id == call)
            .map(|(&(_, internal_id), _)| internal_id)
        else {
            return;
        };
        if let Some(msg) = self
            .domain
            .conversations
            .get_mut(&window_id)
            .and_then(|conv| {
                conv.messages
                    .iter_mut()
                    .find(|m| m.internal_id == internal_id)
            })
        {
            msg.content = MessageContent::Text(text);
            self.ui.changed(window_id);
            self.ui.list_changed();
        }
    }

    pub fn with_time_provider(mut self, tp: Arc<dyn TimeProvider>) -> Self {
        self.time_provider = tp;
        self
    }

    /// Makes `window` active after the user made it.
    pub fn focus(&mut self, window: WindowId) {
        if self.ui.focus(window) {
            self.look(window);
        }
    }

    /// Returns the nickname of a friend. Without a nickname, this is the friend's
    /// own name.
    pub fn friend_name(&self, pk: &PublicKey) -> String {
        match self.config.nicknames.get(pk) {
            Some(nickname) => nickname.clone(),
            None => self.friend_own_name(pk),
        }
    }

    /// Returns the name that a friend set. The history has this name, because
    /// nicknames stay on this device.
    pub fn friend_own_name(&self, pk: &PublicKey) -> String {
        let unnamed = unnamed_friend(pk);
        match self.domain.friends.get(pk) {
            Some(info) if !info.name.is_empty() && info.name != unnamed => info.name.clone(),
            // A device may not name itself.
            _ if crate::sync::is_device(&self.config, pk) => {
                format!("Device {}", crate::utils::short_key(pk))
            }
            _ => unnamed,
        }
    }

    /// Sorts `windows` by name, ignoring case.
    pub fn by_name(&self, mut windows: Vec<WindowId>) -> Vec<WindowId> {
        windows.sort_by_cached_key(|window| {
            let id = match window {
                WindowId::Friend(pk) => pk.0,
                WindowId::Group(group) => group.0,
                WindowId::Conference(conference) => conference.0,
                WindowId::Console | WindowId::Logs | WindowId::Files => [0; 32],
            };
            (self.window_name(*window).to_lowercase(), id)
        });
        windows
    }

    /// Returns the chat name, or the Tox number of the chat until Tox gives a
    /// name.
    pub fn window_name(&self, id: WindowId) -> String {
        if let WindowId::Friend(pk) = id
            && let Some(nickname) = self.config.nicknames.get(&pk)
        {
            return nickname.clone();
        }
        if let Some(conv) = self.domain.conversations.get(&id)
            && !conv.name.is_empty()
        {
            return conv.name.clone();
        }
        let numbered = |what: &str, number: Option<String>, id: &[u8]| match number {
            Some(number) => format!("{what} {number}"),
            None => format!("{what} {}", crate::utils::encode_hex(&id[0..4])),
        };
        match id {
            WindowId::Console => "Status".to_owned(),
            WindowId::Logs => "Logs".to_owned(),
            WindowId::Files => "Files".to_owned(),
            WindowId::Friend(pk) => self.friend_name(&pk),
            WindowId::Group(g) => numbered(
                "Group",
                self.session
                    .group_numbers
                    .iter()
                    .find_map(|(number, id)| (*id == g).then(|| number.to_string())),
                &g.0,
            ),
            WindowId::Conference(c) => numbered(
                "Conference",
                self.session
                    .conference_numbers
                    .iter()
                    .find_map(|(number, id)| (*id == c).then(|| number.to_string())),
                &c.0,
            ),
        }
    }

    pub fn should_highlight(&self, window_id: WindowId, text: &str) -> bool {
        self.highlight_patterns(window_id)
            .iter()
            .any(|re| re.is_match(text))
    }

    fn highlight_patterns(&self, window_id: WindowId) -> Vec<Regex> {
        let mut highlights = self.config.highlight_strings.clone();
        highlights.push(self.domain.self_name.clone());

        if let WindowId::Group(chat_id) = window_id
            && let Some(conv) = self.domain.conversations.get(&WindowId::Group(chat_id))
            && let Some(self_name) = &conv.self_name
        {
            highlights.push(self_name.clone());
        }

        highlights
            .iter()
            .filter_map(|h| mention_pattern(h))
            .collect()
    }

    fn push_console_message(&mut self, msg_type: ConsoleMessageType, content: MessageContent) {
        let console = &mut self.domain.console_messages;
        console.push_back(ConsoleMessage {
            msg_type,
            content,
            timestamp: self.time_provider.now_local(),
        });
        if console.len() > MAX_CONSOLE_MESSAGES {
            console.pop_front();
        }
    }

    pub fn add_console_message(&mut self, msg_type: ConsoleMessageType, content: String) {
        self.push_console_message(msg_type, MessageContent::Text(content));
        self.ui.changed(WindowId::Console);
        self.ui.list_changed();
    }

    pub fn add_info_message(&mut self, content: MessageContent) {
        self.add_system_message(ConsoleMessageType::Info, content);
    }

    pub fn add_status_message(&mut self, content: MessageContent) {
        self.add_system_message(ConsoleMessageType::Status, content);
    }

    pub fn add_error_message(&mut self, content: MessageContent) {
        self.add_system_message(ConsoleMessageType::Error, content);
    }

    fn add_system_message(&mut self, msg_type: ConsoleMessageType, content: MessageContent) {
        // Without a chat on screen, the message goes to the console.
        let window = self.ui.active_window().unwrap_or(WindowId::Console);
        self.add_system_message_to(window, msg_type, content);
    }

    pub fn add_system_message_to(
        &mut self,
        window_id: WindowId,
        msg_type: ConsoleMessageType,
        content: MessageContent,
    ) -> Option<Message> {
        match window_id {
            WindowId::Console | WindowId::Logs | WindowId::Files => {
                self.push_console_message(msg_type, content);
                self.ui.changed(window_id);
                self.ui.list_changed();
                None
            }
            WindowId::Friend(_) | WindowId::Group(_) | WindowId::Conference(_) => {
                if !self.domain.conversations.contains_key(&window_id) {
                    return None;
                }
                let highlighted = if let MessageContent::Text(text) = &content {
                    self.should_highlight(window_id, text)
                } else {
                    false
                };
                let internal_id = self.domain.next_internal_id;
                self.domain.next_internal_id = self.domain.next_internal_id.next();
                let msg = Message {
                    internal_id,
                    sender: SYSTEM_SENDER.to_owned(),
                    sender_pk: None,
                    is_self: false,
                    content,
                    timestamp: self.time_provider.now_local(),
                    status: MessageStatus::Incoming,
                    message_type: MessageType::Normal,
                    highlighted,
                    privately: None,
                };
                self.show(window_id, msg.clone());
                Some(msg)
            }
        }
    }

    fn show(&mut self, window_id: WindowId, msg: Message) {
        let active = self.ui.active_window() == Some(window_id);
        let Some(conv) = self.domain.conversations.get_mut(&window_id) else {
            return;
        };
        conv.messages.push(msg);
        if !active {
            self.ui.unread(window_id);
        }
        self.ui.changed(window_id);
        self.ui.list_changed();
    }

    /// Records a chat notice event for linked devices and displays it locally
    /// when enabled in config.
    pub fn add_notice(&mut self, window_id: WindowId, content: Content) -> Vec<Cmd> {
        if !self.domain.conversations.contains_key(&window_id) {
            return Vec::new();
        }
        let time = self.time_provider.now_local().timestamp_millis();
        let Some(msg) = history::message_of(
            &self.viewer(window_id),
            self.domain.next_internal_id,
            time,
            content.clone(),
        ) else {
            return Vec::new();
        };
        self.domain.next_internal_id = self.domain.next_internal_id.next();
        if !self.hides(&content) {
            self.show(window_id, msg.clone());
        }
        self.record_content(window_id, &msg, || Some(content))
    }

    fn hides(&self, content: &Content) -> bool {
        SystemMessageType::of(content)
            .is_some_and(|kind| !self.config.enabled_system_messages.contains(&kind))
    }

    pub fn ensure_friend_window(&mut self, pk: PublicKey) {
        self.ensure_friend_conversation(pk);
        self.ui.open_window(WindowId::Friend(pk));
    }

    fn ensure_friend_conversation(&mut self, pk: PublicKey) {
        let default_name = self.friend_own_name(&pk);
        self.ensure_conversation(WindowId::Friend(pk), default_name);
    }

    /// Closes `window_id` and leaves the underlying group or conference.
    pub fn close_window(&mut self, window_id: WindowId) -> Vec<Cmd> {
        let mut cmds = Vec::new();
        match window_id {
            WindowId::Group(chat_id) => {
                cmds.push(Cmd::Tox(ToxAction::LeaveGroup(chat_id)));
            }
            WindowId::Conference(conf_id) => {
                cmds.push(Cmd::Tox(ToxAction::DeleteConference(conf_id)));
            }
            WindowId::Console | WindowId::Friend(_) | WindowId::Logs | WindowId::Files => {}
        }

        self.ui.retain_windows(&mut |id| *id != window_id);
        self.domain.conversations.remove(&window_id);
        self.message_events
            .retain(|(window, _), _| *window != window_id);
        self.ui.forget(window_id);
        cmds
    }

    /// Creates the window with an empty name. Tox reports the name later.
    pub fn ensure_group_window(&mut self, chat_id: GroupChatId) {
        self.ensure_conversation_window(WindowId::Group(chat_id), String::new());
    }

    /// Creates the window with an empty name. Tox reports the name later.
    pub fn ensure_conference_window(&mut self, conference_id: ConferenceId) {
        self.ensure_conversation_window(WindowId::Conference(conference_id), String::new());
    }

    fn ensure_conversation_window(&mut self, window_id: WindowId, default_name: String) {
        self.ensure_conversation(window_id, default_name);
        self.ui.open_window(window_id);
    }

    fn ensure_conversation(&mut self, window_id: WindowId, default_name: String) {
        if let Entry::Vacant(entry) = self.domain.conversations.entry(window_id) {
            entry.insert(Conversation {
                name: default_name,
                messages: Vec::new(),
                topic: None,
                peers: Vec::new(),
                self_role: None,
                self_name: None,
                ignored_peers: HashSet::new(),
            });
            self.load_history(window_id);
        }
        self.ui.list_changed();
    }

    pub fn total_messages_for(&self, id: WindowId) -> usize {
        match id {
            WindowId::Console => self.domain.console_messages.len(),
            WindowId::Logs => self.domain.tox_logs.values().map(|v| v.len()).sum(),
            WindowId::Files => self.domain.file_transfers.len(),
            WindowId::Friend(_) | WindowId::Group(_) | WindowId::Conference(_) => self
                .domain
                .conversations
                .get(&id)
                .map(|c| c.messages.len())
                .unwrap_or(0),
        }
    }

    pub fn add_outgoing_message(
        &mut self,
        window_id: WindowId,
        message_type: MessageType,
        content: String,
    ) -> (InternalMessageId, Message) {
        self.add_outgoing(window_id, message_type, content, None)
    }

    /// A private message to one peer in a group.
    pub fn add_outgoing_private_message(
        &mut self,
        chat_id: GroupChatId,
        to: PublicKey,
        message_type: MessageType,
        content: String,
    ) -> (InternalMessageId, Message) {
        self.add_outgoing(WindowId::Group(chat_id), message_type, content, Some(to))
    }

    fn add_outgoing(
        &mut self,
        window_id: WindowId,
        message_type: MessageType,
        content: String,
        privately: Option<PublicKey>,
    ) -> (InternalMessageId, Message) {
        self.ensure_window(window_id);

        let internal_id = self.domain.next_internal_id;
        self.domain.next_internal_id = self.domain.next_internal_id.next();

        let msg = Message {
            internal_id,
            sender: self.own_name(window_id),
            sender_pk: Some(self.domain.self_public_key()),
            is_self: true,
            content: MessageContent::Text(content),
            timestamp: self.time_provider.now_local(),
            status: MessageStatus::Pending,
            message_type,
            highlighted: false,
            privately,
        };

        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            conv.messages.push(msg.clone());
            self.ui.changed(window_id);
        }

        (internal_id, msg)
    }

    /// Returns our nickname in `window_id`, or our profile name if none is set.
    pub fn own_name(&self, window_id: WindowId) -> String {
        self.domain
            .conversations
            .get(&window_id)
            .and_then(|conv| conv.self_name.clone())
            .unwrap_or_else(|| self.domain.self_name.clone())
    }

    /// Returns the name of a member from the member list of the chat. Every
    /// line about the member uses this name.
    pub fn member_name(&self, window_id: WindowId, pk: PublicKey) -> Option<String> {
        if pk == self.domain.self_public_key() {
            return Some(self.own_name(window_id));
        }
        self.domain
            .conversations
            .get(&window_id)?
            .peers
            .iter()
            .find(|peer| peer.id == PeerId(pk))
            .map(|peer| peer.name.clone())
    }

    pub fn add_outgoing_friend_message(
        &mut self,
        pk: PublicKey,
        message_type: MessageType,
        msg: String,
    ) -> (InternalMessageId, Message) {
        self.add_outgoing_message(WindowId::Friend(pk), message_type, msg)
    }

    pub fn add_friend_message(
        &mut self,
        pk: PublicKey,
        message_type: MessageType,
        msg: String,
    ) -> Option<Message> {
        let window_id = WindowId::Friend(pk);
        self.ensure_friend_window(pk);

        let sender = self.friend_own_name(&pk);
        let sender_pk = self
            .domain
            .friends
            .get(&pk)
            .map_or(Some(pk), |info| info.public_key);

        self.add_incoming_message(window_id, message_type, sender, msg, sender_pk, false)
    }

    pub fn add_group_message(
        &mut self,
        chat_id: GroupChatId,
        message_type: MessageType,
        sender: String,
        content: String,
        sender_pk: Option<PublicKey>,
    ) -> Option<Message> {
        self.ensure_group_window(chat_id);
        self.add_incoming_message(
            WindowId::Group(chat_id),
            message_type,
            sender,
            content,
            sender_pk,
            false,
        )
    }

    /// A private message from a peer in a group.
    pub fn add_private_group_message(
        &mut self,
        chat_id: GroupChatId,
        message_type: MessageType,
        sender: String,
        content: String,
        from: PublicKey,
    ) -> Option<Message> {
        self.ensure_group_window(chat_id);
        self.add_incoming_message(
            WindowId::Group(chat_id),
            message_type,
            sender,
            content,
            Some(from),
            true,
        )
    }

    pub fn add_conference_message(
        &mut self,
        conference_id: ConferenceId,
        message_type: MessageType,
        sender: String,
        content: String,
        sender_pk: Option<PublicKey>,
    ) -> Option<Message> {
        self.ensure_conference_window(conference_id);
        self.add_incoming_message(
            WindowId::Conference(conference_id),
            message_type,
            sender,
            content,
            sender_pk,
            false,
        )
    }

    /// Notes something new in `window_id`. The window on screen shows no unread
    /// messages, but we only record them as read once the user does something.
    pub(crate) fn arrived(&mut self, window_id: WindowId) {
        if self.ui.active_window() != Some(window_id) {
            self.ui.unread(window_id);
        }
        self.ui.list_changed();
    }

    fn add_incoming_message(
        &mut self,
        window_id: WindowId,
        message_type: MessageType,
        sender: String,
        content: String,
        sender_pk: Option<PublicKey>,
        private: bool,
    ) -> Option<Message> {
        let highlighted = self.should_highlight(window_id, &content);
        let me = self.domain.self_public_key();
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            let internal_id = self.domain.next_internal_id;
            self.domain.next_internal_id = self.domain.next_internal_id.next();
            let is_self = sender_pk.as_ref().map(|pk| *pk == me).unwrap_or(false);
            let msg = Message {
                internal_id,
                sender,
                sender_pk,
                is_self,
                content: MessageContent::Text(content),
                timestamp: self.time_provider.now_local(),
                status: MessageStatus::Incoming,
                message_type,
                highlighted,
                privately: sender_pk.filter(|_| private),
            };
            conv.messages.push(msg.clone());
            if !is_self {
                self.arrived(window_id);
            }
            self.ui.changed(window_id);
            self.ui.list_changed();
            Some(msg)
        } else {
            None
        }
    }

    /// Removes friend state, closes the chat window, and deletes the friend from Tox.
    pub fn remove_friend(&mut self, pk: PublicKey) -> Vec<Cmd> {
        let mut cmds = Vec::new();
        // A device syncs as a friend. Without the friend, it's no longer a device.
        if crate::sync::is_device(&self.config, &pk) {
            cmds.extend(crate::sync::set_device(self, pk, false));
        }
        if self.session.calls.contains_key(&pk) {
            cmds.push(Cmd::Tox(ToxAction::CallHangUp(pk)));
            cmds.extend(crate::sync::calls::ended(self, pk));
        }
        // Tox cancels active transfers silently when removing a friend.
        self.domain.file_transfers.retain(|file_id, transfer| {
            let theirs = transfer.friend_pk == pk;
            if theirs {
                cmds.push(Cmd::IO(IOAction::CancelFile(pk, *file_id)));
            }
            !theirs
        });
        let window_id = WindowId::Friend(pk);
        self.domain.friends.remove(&pk);
        self.domain.conversations.remove(&window_id);
        self.message_events
            .retain(|(window, _), _| *window != window_id);
        self.ui.retain_windows(&mut |&w| w != window_id);
        cmds.push(Cmd::Tox(ToxAction::DeleteFriend(pk)));
        if self.config.nicknames.contains_key(&pk) {
            cmds.extend(crate::update::set_nickname(self, pk, String::new()));
        }
        cmds
    }

    /// Queues a pending request or invite and replaces any matching earlier
    /// entry. Returns false when the pending queue is full.
    pub fn add_pending(&mut self, item: PendingItem) -> bool {
        let pending = &mut self.domain.pending_items;
        if let Some(old) = pending.iter_mut().find(|old| old.same(&item)) {
            *old = item;
        } else if pending.len() >= MAX_PENDING_ITEMS {
            return false;
        } else {
            pending.push(item);
        }
        true
    }

    pub fn ensure_window(&mut self, window_id: WindowId) {
        match window_id {
            WindowId::Friend(pk) => self.ensure_friend_window(pk),
            WindowId::Group(g) => self.ensure_group_window(g),
            WindowId::Conference(c) => self.ensure_conference_window(c),
            WindowId::Console | WindowId::Logs | WindowId::Files => {
                self.ui.open_window(window_id);
            }
        }
    }

    pub fn add_file_transfer_message(
        &mut self,
        window_id: WindowId,
        is_self: bool,
        file_id: FileId,
        filename: String,
        size: u64,
        is_incoming: bool,
    ) -> Option<Message> {
        let me = self.domain.self_public_key();
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            let internal_id = self.domain.next_internal_id;
            self.domain.next_internal_id = self.domain.next_internal_id.next();

            let sender = if is_self {
                conv.self_name
                    .clone()
                    .unwrap_or_else(|| self.domain.self_name.clone())
            } else {
                match window_id {
                    WindowId::Friend(pk) => self
                        .domain
                        .friends
                        .get(&pk)
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| unnamed_friend(&pk)),
                    WindowId::Console
                    | WindowId::Group(_)
                    | WindowId::Conference(_)
                    | WindowId::Logs
                    | WindowId::Files => SYSTEM_SENDER.to_owned(),
                }
            };

            let msg = Message {
                internal_id,
                sender,
                sender_pk: if is_self {
                    Some(me)
                } else {
                    match window_id {
                        WindowId::Friend(pk) => Some(pk),
                        WindowId::Console
                        | WindowId::Group(_)
                        | WindowId::Conference(_)
                        | WindowId::Logs
                        | WindowId::Files => None,
                    }
                },
                is_self,
                content: MessageContent::FileTransfer {
                    file_id: Some(file_id),
                    name: filename,
                    size,
                    progress: 0.0,
                    speed: "0 B/s".to_owned(),
                    is_incoming,
                    blob: None,
                },
                timestamp: self.time_provider.now_local(),
                status: if is_self {
                    MessageStatus::Pending
                } else {
                    MessageStatus::Incoming
                },
                message_type: MessageType::Normal,
                highlighted: false,
                privately: None,
            };

            conv.messages.push(msg.clone());
            if !is_self {
                self.arrived(window_id);
            }
            self.ui.changed(window_id);
            Some(msg)
        } else {
            None
        }
    }

    pub fn add_tox_log(
        &mut self,
        level: LogLevel,
        file: String,
        line: u32,
        func: String,
        message: String,
    ) {
        if self.ui.logs_paused() {
            return;
        }
        let item = ToxLogItem {
            level,
            file,
            line,
            func,
            message,
            timestamp: self.time_provider.now_local(),
        };

        self.ui.logged(&item);

        let bucket = self.domain.tox_logs.entry(level).or_default();
        bucket.push_back(item);
        if bucket.len() > 200 {
            bucket.pop_front();
        }
        self.ui.changed(WindowId::Logs);
        self.ui.list_changed();
    }

    pub fn update_file_progress(
        &mut self,
        pk: PublicKey,
        file: FileId,
        transferred: u64,
        total_size: u64,
        speed: String,
    ) {
        let window_id = WindowId::Friend(pk);
        let mut updated_idx = None;
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            for (i, msg) in conv.messages.iter_mut().enumerate().rev() {
                if let MessageContent::FileTransfer {
                    file_id: Some(fid),
                    progress,
                    speed: msg_speed,
                    ..
                } = &mut msg.content
                    && *fid == file
                {
                    if total_size > 0 {
                        *progress = transferred as f64 / total_size as f64;
                    }
                    *msg_speed = speed;
                    updated_idx = Some(i);
                    break;
                }
            }
        }

        if let Some(idx) = updated_idx {
            self.ui.changed_message(window_id, idx);
        }
    }

    pub fn file_message(&mut self, pk: PublicKey, file: FileId) -> Option<&mut Message> {
        self.domain
            .conversations
            .get_mut(&WindowId::Friend(pk))?
            .messages
            .iter_mut()
            .rev()
            .find(|msg| {
                matches!(&msg.content, MessageContent::FileTransfer { file_id: Some(id), .. } if *id == file)
            })
    }

    pub fn update_file_status(
        &mut self,
        pk: PublicKey,
        file: FileId,
        status: MessageStatus,
    ) -> Option<Message> {
        let window_id = WindowId::Friend(pk);
        let mut updated_msg = None;
        let mut updated_idx = None;
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            for (i, msg) in conv.messages.iter_mut().enumerate().rev() {
                if let MessageContent::FileTransfer {
                    file_id: Some(fid), ..
                } = &msg.content
                    && *fid == file
                {
                    msg.status = status;
                    updated_msg = Some(msg.clone());
                    updated_idx = Some(i);
                    break;
                }
            }
        }
        if let Some(idx) = updated_idx {
            self.ui.changed_message(window_id, idx);
        }
        updated_msg
    }

    pub fn mark_message_status(
        &mut self,
        window_id: WindowId,
        internal_id: InternalMessageId,
        status: MessageStatus,
    ) -> Option<Message> {
        let mut updated_msg = None;
        let mut updated_idx = None;
        if let Some(conv) = self.domain.conversations.get_mut(&window_id) {
            for (i, m) in conv.messages.iter_mut().enumerate().rev() {
                if m.internal_id == internal_id {
                    m.status = status;
                    updated_msg = Some(m.clone());
                    updated_idx = Some(i);
                    break;
                }
            }
        }
        if let Some(idx) = updated_idx {
            self.ui.changed_message(window_id, idx);
        }
        updated_msg
    }

    pub fn reconcile(
        &mut self,
        friends: Vec<FriendInfo>,
        groups: Vec<GroupReconcileInfo>,
        conferences: Vec<ConferenceReconcileInfo>,
    ) {
        self.session.group_numbers.clear();
        self.session.conference_numbers.clear();
        self.session.group_peer_numbers.clear();

        let mut new_friends_map = HashMap::new();
        for info in friends {
            if let Some(pk) = info.public_key {
                new_friends_map.insert(pk, info);
            }
        }
        self.domain.friends = new_friends_map;

        for info in groups {
            self.session.group_numbers.insert(info.number, info.chat_id);
            self.ensure_group_window(info.chat_id);

            if let Some(conv) = self
                .domain
                .conversations
                .get_mut(&WindowId::Group(info.chat_id))
            {
                if let Some(n) = info.name.filter(|n| !n.is_empty()) {
                    conv.name = n;
                }
                conv.self_role = info.role;
                conv.self_name = info.self_name;
            }
        }

        for info in conferences {
            self.session.conference_numbers.insert(info.number, info.id);
            self.ensure_conference_window(info.id);

            if let Some(conv) = self
                .domain
                .conversations
                .get_mut(&WindowId::Conference(info.id))
                && let Some(t) = info.title.filter(|t| !t.is_empty())
            {
                conv.name = t;
            }
        }

        // Leave friend windows as the user left them.
        let friend_pks: Vec<_> = self.domain.friends.keys().cloned().collect();
        for pk in friend_pks {
            self.ensure_friend_conversation(pk);
            let Some(info) = self.domain.friends.get(&pk) else {
                continue;
            };
            if let Some(conv) = self.domain.conversations.get_mut(&WindowId::Friend(pk))
                && !info.name.is_empty()
                && info.name != conv.name
            {
                conv.name = info.name.clone();
            }
        }

        // Leave conversations missing from Tox intact so chat history is not
        // lost.

        // Peers from the saved state may be duplicated, and aren't online yet.
        for conv in self.domain.conversations.values_mut() {
            let mut seen = std::collections::HashSet::new();
            conv.peers.retain(|p| seen.insert(p.id));
            for peer in &mut conv.peers {
                peer.seen_online = false;
                peer.status = UserStatus::None;
            }
        }

        self.ui.list_changed();
    }
}

pub mod vectorize_map {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};
    use std::collections::HashMap;
    use std::hash::Hash;

    pub fn serialize<K, V, S>(map: &HashMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(map.len()))?;
        for entry in map {
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<HashMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Eq + Hash,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let vec = Vec::<(K, V)>::deserialize(deserializer)?;
        Ok(vec.into_iter().collect())
    }
}

pub struct ToxSelfInfo {
    pub tox_id: Address,
    pub name: String,
    pub status_msg: String,
    pub status_type: UserStatus,
}

/// Opens the account of a profile with `load`. On a linked profile, the Tox
/// instance only has the device key. The home is the only friend, and the
/// account belongs to the home.
pub fn open_account<V: View>(
    self_info: ToxSelfInfo,
    friends: Vec<FriendInfo>,
    home: Option<PublicKey>,
    load: impl FnOnce(ToxSelfInfo, Vec<FriendInfo>) -> Model<V>,
) -> Model<V> {
    let device = self_info.tox_id;
    let mut m = match home {
        Some(home) => load(
            ToxSelfInfo {
                tox_id: Address::from_public_key(home, 0),
                ..self_info
            },
            Vec::new(),
        ),
        None => load(self_info, friends),
    };
    if let Some(home) = home {
        crate::sync::linked::started(&mut m, device, home);
    }
    m
}

pub fn initialize_model<V: View>(
    self_info: ToxSelfInfo,
    friends: Vec<FriendInfo>,
    groups: Vec<GroupReconcileInfo>,
    conferences: Vec<ConferenceReconcileInfo>,
    saved_config: Config,
    runtime_config: Config,
    ui: V,
) -> Model<V> {
    let domain = DomainState::new(
        self_info.tox_id,
        self_info.name,
        self_info.status_msg,
        self_info.status_type,
    );
    let mut m = Model::new(domain, saved_config, runtime_config, ui);
    m.reconcile(friends, groups, conferences);
    // Without saved windows, open a window for every friend.
    let friend_pks: Vec<_> = m.domain.friends.keys().cloned().collect();
    for pk in friend_pks {
        m.ensure_friend_window(pk);
    }
    m
}

pub fn load_history<V: View>(m: &mut Model<V>, config_dir: &Path) {
    m.blobs = Blobs::load(config_dir);
    let path = config_dir.join(EVENTS_FILE);
    match read_log(&path) {
        Ok(records) => {
            let bad = records
                .iter()
                .filter(|record| m.events.insert(record).is_err())
                .count();
            if bad > 0 {
                m.add_console_message(
                    ConsoleMessageType::Error,
                    format!("Skipped {} unreadable events in {}", bad, EVENTS_FILE),
                );
            }
        }
        Err(e) => m.add_console_message(
            ConsoleMessageType::Error,
            format!("Failed to read {}: {}", EVENTS_FILE, e),
        ),
    }
    let conversations: Vec<WindowId> = m.domain.conversations.keys().copied().collect();
    for window_id in conversations {
        m.load_history(window_id);
    }
    let me = m.domain.self_public_key();
    m.account = AccountState::of(&m.events, &GraphId::account(&me));
    let legacy: Vec<ReadMark> = m
        .account
        .read
        .iter()
        .map(|(&graph, &(rank, event))| ReadMark { graph, rank, event })
        .collect();
    let _ = session::merge_read(&legacy, &mut m.session.read_marks);
    match read_marks_load(&config_dir.join(READ_MARKS_FILE)) {
        Ok(marks) => {
            let _ = session::merge_read(&marks, &mut m.session.read_marks);
        }
        Err(e) => m.add_console_message(
            ConsoleMessageType::Error,
            format!("Failed to read {}: {}", READ_MARKS_FILE, e),
        ),
    }
    if let Some(replica) = &mut m.session.replica {
        for (&graph, &(rank, event)) in &m.session.read_marks {
            let _ = replica.mark_read(ReadMark { graph, rank, event });
        }
    }
    m.alerts = Alerts::new(me);
    for device in m.account.push_endpoints.keys() {
        if crate::sync::is_device(&m.config, device) {
            m.alerts.register(*device, false);
        }
    }
}
