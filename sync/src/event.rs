//! Events: the immutable, content-addressed records all account state is
//! derived from. Encoded with tox-proto.

use std::io::{self, Read};

use sha2::{Digest, Sha256};
use tox_proto::{Kept, ToxProto};
use toxcore::types::{ConferenceId, FileId, GroupChatId, MessageType, PublicKey};

use crate::fact::{Privacy, Role, Subject, Value};
use crate::setting::{Scope, Setting};

pub type DecodeError = tox_proto::Error;

const VERSION: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ToxProto)]
#[tox(flat)]
pub struct EventId(pub [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ToxProto)]
#[tox(flat)]
pub struct GraphId(pub [u8; 32]);

/// Blob ID: the SHA-256 of the file bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ToxProto)]
#[tox(flat)]
pub struct BlobId(pub [u8; 32]);

impl BlobId {
    pub fn of(mut bytes: impl Read) -> io::Result<Self> {
        let mut hash = Sha256::new();
        let mut buf = [0; 64 * 1024];
        loop {
            match bytes.read(&mut buf)? {
                0 => return Ok(Self(hash.finalize().into())),
                #[cfg_attr(
                    tokstyle,
                    expect(tokstyle::peer_panic, reason = "Read::read guarantees n <= buf.len()")
                )]
                n => hash.update(&buf[..n]),
            }
        }
    }
}

impl EventId {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl GraphId {
    fn of(parts: &[&[u8]]) -> Self {
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part);
        }
        Self(hash.finalize().into())
    }

    pub fn account(account: &PublicKey) -> Self {
        Self::of(&[b"account", &account.0])
    }

    pub fn friend(account: &PublicKey, friend: &PublicKey) -> Self {
        Self::of(&[b"friend", &account.0, &friend.0])
    }

    pub fn group(chat_id: &GroupChatId) -> Self {
        Self::of(&[b"group", &chat_id.0])
    }

    pub fn conference(id: &ConferenceId) -> Self {
        Self::of(&[b"conference", &id.0])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ToxProto)]
#[repr(u8)]
pub enum ChatId {
    Group(GroupChatId) = 0,
    Conference(ConferenceId) = 1,
}

/// An account that a client holds. `account` is the key of its home, and `home`
/// is true if the client is that home.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToxProto)]
pub struct HeldAccount {
    pub account: PublicKey,
    pub name: String,
    pub home: bool,
}

/// Kind of chat that a `ChatId` refers to.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum ChatKind {
    Group = 0,
    Conference = 1,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

impl ChatId {
    /// Returns the conversation graph ID for this chat.
    pub fn graph(&self) -> GraphId {
        match self {
            Self::Group(id) => GraphId::group(id),
            Self::Conference(id) => GraphId::conference(id),
        }
    }
}

/// Variant discriminants are the tags on the wire. A variant with a single
/// field is encoded as `[tag, field]`, so it can't get more fields later. New
/// fields go on variants with several fields, marked `#[tox(default)]`.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum Content {
    // Conversation kinds (in a conversation graph) are numbered from 0, and
    // account kinds from 64. account-sync.md says why.

    // We store message bytes as Tox gives them. Clients decode the text
    // themselves.
    Received {
        from: Option<PublicKey>,
        sender: String,
        message: Vec<u8>,
        kind: MessageType,
    } = 0,
    Send {
        sender: String,
        message: Vec<u8>,
        kind: MessageType,
    } = 1,
    Sent {
        intent: EventId,
    } = 2,
    Delivered {
        intent: EventId,
    } = 3,
    Notice {
        text: String,
    } = 4,
    /// A file transfer. In events from a device, `blob` names the file to send
    /// through the home.
    File {
        sender: String,
        file_id: Option<FileId>,
        name: String,
        size: u64,
        incoming: bool,
        #[tox(default)]
        blob: Option<BlobId>,
    } = 5,
    /// File transfer end. On success, `blob` has the file content, which the
    /// home holds.
    FileEnded {
        file: EventId,
        ok: bool,
        #[tox(default)]
        blob: Option<BlobId>,
    } = 6,
    /// Device response to a file transfer offered to the home device.
    FileAnswered {
        file: EventId,
        accepted: bool,
    } = 7,
    /// A call with the friend, ringing.
    Call {
        sender: String,
        incoming: bool,
        video: bool,
    } = 8,
    /// Call duration in milliseconds, or `None` if the call never connected.
    CallEnded {
        call: EventId,
        duration: Option<u64>,
        /// It rang here and was declined, so it wasn't missed.
        #[tox(default)]
        declined: bool,
    } = 9,
    /// Private group message sent to the account by `from`.
    ReceivedPrivately {
        from: PublicKey,
        sender: String,
        message: Vec<u8>,
        kind: MessageType,
    } = 10,
    /// "Please send this to `to` alone": `Sent` and `Delivered` answer it as
    /// they answer `Send`.
    SendPrivately {
        to: PublicKey,
        sender: String,
        message: Vec<u8>,
        kind: MessageType,
    } = 11,
    // Tags 12 to 17 are chat events that clients show as text. `by` is the peer
    // that did it (if Tox says), with name `name`.
    PeerJoined {
        peer: PublicKey,
        name: String,
    } = 12,
    /// Peer left the chat. `name` records the display name at exit.
    PeerLeft {
        peer: PublicKey,
        name: String,
    } = 13,
    PeerRenamed {
        peer: PublicKey,
        old: String,
        name: String,
    } = 14,
    TopicSet {
        by: Option<PublicKey>,
        name: String,
        topic: String,
    } = 15,
    /// Chat name: the title of a conference or the name of a group.
    TitleSet {
        by: Option<PublicKey>,
        name: String,
        title: String,
    } = 16,
    /// `peer` got `role`, or was kicked if it's absent.
    Moderated {
        by: Option<PublicKey>,
        name: String,
        peer: Option<PublicKey>,
        peer_name: String,
        role: Option<Role>,
    } = 17,
    /// The home took `event` from a device but can't carry it out. The
    /// `reason` says why.
    Refused {
        event: EventId,
        reason: String,
    } = 18,

    WantFriend {
        pk: PublicKey,
        request_message: Option<String>,
        /// Combined with `pk` to form the target Tox address for a friend request.
        #[tox(default)]
        nospam: Option<u32>,
    } = 64,
    UnwantFriend {
        pk: PublicKey,
    } = 65,
    /// Read marker: messages in `graph` are read up to `event` (rank `rank`).
    ReadUpTo {
        graph: GraphId,
        event: EventId,
        rank: u64,
    } = 66,
    FriendRequest {
        pk: PublicKey,
        message: String,
    } = 67,
    /// `chat` shows with `into`, as `bot` in `chat` and `into_bot` in `into`
    /// relay messages between them. Unmerged if `merged` is false.
    MergeChat {
        chat: ChatId,
        bot: PublicKey,
        into: ChatId,
        into_bot: PublicKey,
        merged: bool,
    } = 68,
    /// `bot` in `chat` relays messages from another chat as `<name> text`. It
    /// stops if `relays` is false.
    RelayBot {
        chat: ChatId,
        bot: PublicKey,
        relays: bool,
    } = 69,
    /// Value of `subject` from Tox.
    Fact {
        subject: Subject,
        value: Value,
    } = 70,
    /// A value that a device wants Tox to report for `subject`.
    Want {
        subject: Subject,
        value: Value,
    } = 71,
    /// Friend `from` invites the account to a chat named `name` (empty for
    /// conferences). Tox joins the chat with the `invite` data.
    ChatInvite {
        from: PublicKey,
        kind: ChatKind,
        name: String,
        invite: Vec<u8>,
    } = 72,
    /// Device response to `invite`: accept (with optional group password) or
    /// decline.
    AnswerInvite {
        invite: EventId,
        join: bool,
        #[tox(default)]
        password: Option<String>,
    } = 73,
    /// Result of a join by the home from `invite`. `chat` is the joined chat,
    /// or None if Tox refused. `needs_password` is true if the refusal was
    /// because of a missing or wrong password.
    InviteJoined {
        invite: EventId,
        chat: Option<ChatId>,
        #[tox(default)]
        needs_password: bool,
    } = 74,
    /// Sets `setting` for `scope`; per scope and kind, the last writer wins.
    Setting {
        scope: Scope,
        setting: Kept<Setting>,
    } = 75,
    /// Back to the default: no setting of `kind` for `scope`.
    ClearSetting {
        scope: Scope,
        kind: u32,
    } = 76,
    /// `pk` is a device of the account, named `name`.
    Device {
        pk: PublicKey,
        name: String,
    } = 77,
    /// `pk` is no longer a device of the account.
    DeviceGone {
        pk: PublicKey,
    } = 78,
    /// Asks the home to found a chat called `name`. If `kind` is a group,
    /// `privacy` says whether it's public.
    NewChat {
        kind: ChatKind,
        name: String,
        privacy: Privacy,
    } = 79,
    /// Request for the home device to join a public group by `chat_id`.
    JoinChat {
        chat_id: GroupChatId,
        password: Option<String>,
    } = 80,
    /// Asks the home to invite `friend` to `chat`.
    InviteToChat {
        chat: ChatId,
        friend: PublicKey,
    } = 81,
    /// Result of the `NewChat` or `JoinChat` event `intent` on the home: the
    /// chat, or None if Tox refused.
    ChatJoined {
        intent: EventId,
        chat: Option<ChatId>,
    } = 82,
    /// Registers a Web Push endpoint (`url`, P-256 public `key`, and `auth`
    /// secret) for `device`. An empty `url` clears it.
    PushEndpoint {
        device: PublicKey,
        url: String,
        key: Vec<u8>,
        auth: Vec<u8>,
    } = 83,
    /// Describes `device`: the client `app`, the `host` (device name of a phone,
    /// host name of a computer), the `os` and the `accounts` the client holds.
    DeviceInfo {
        device: PublicKey,
        app: String,
        host: String,
        os: String,
        accounts: Vec<HeldAccount>,
    } = 84,
    /// From a newer version: stored and passed on, but not understood.
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

impl Content {
    /// Whether the home wakes the account's devices for this: something
    /// arrived that a person wants to hear about.
    pub fn wakes(&self) -> bool {
        match self {
            Content::Received { .. }
            | Content::ReceivedPrivately { .. }
            | Content::FriendRequest { .. }
            | Content::ChatInvite { .. } => true,
            Content::File { incoming, .. } | Content::Call { incoming, .. } => *incoming,
            Content::Send { .. }
            | Content::Sent { .. }
            | Content::Delivered { .. }
            | Content::Notice { .. }
            | Content::FileEnded { .. }
            | Content::FileAnswered { .. }
            | Content::CallEnded { .. }
            | Content::SendPrivately { .. }
            | Content::PeerJoined { .. }
            | Content::PeerLeft { .. }
            | Content::PeerRenamed { .. }
            | Content::TopicSet { .. }
            | Content::TitleSet { .. }
            | Content::Moderated { .. }
            | Content::Refused { .. }
            | Content::WantFriend { .. }
            | Content::UnwantFriend { .. }
            | Content::ReadUpTo { .. }
            | Content::MergeChat { .. }
            | Content::RelayBot { .. }
            | Content::Fact { .. }
            | Content::Want { .. }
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
            | Content::Unknown { .. } => false,
        }
    }
}

/// Maximum distance of an event time from the epoch in ms, either way. This is
/// the range of dates in ECMAScript and Dart.
pub const MAX_TIME: i64 = 8_640_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
pub struct Event {
    pub graph: GraphId,
    pub author: PublicKey,
    pub parents: Vec<EventId>,
    pub rank: u64,
    /// Time when the author wrote this event, in milliseconds since the Unix
    /// epoch.
    pub time: i64,
    pub content: Content,
}

impl Event {
    /// Encodes the event as `[version, event]`. The hash of this encoding is
    /// the event ID.
    #[expect(clippy::expect_used, reason = "writing to memory can't fail")]
    pub fn encode(&self) -> Vec<u8> {
        tox_proto::serialize(&(VERSION, self)).expect("events always encode")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        match tox_proto::deserialize_exact::<(u8, Event)>(bytes)? {
            (VERSION, event) if (-MAX_TIME..=MAX_TIME).contains(&event.time) => Ok(event),
            (VERSION, event) => Err(DecodeError::Deserialize(format!(
                "Time {} out of range",
                event.time
            ))),
            (version, _) => Err(DecodeError::Deserialize(format!(
                "Unknown event version {}",
                version
            ))),
        }
    }
}
