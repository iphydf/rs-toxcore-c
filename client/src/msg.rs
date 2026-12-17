use crate::model::{GroupSettings, InternalMessageId, WindowId};
use crate::sync::event::{BlobId, ChatId, ChatKind, EventId};
use crate::sync::fact::Privacy;
use crate::sync::wake::{Outcome, Push};
use std::path::PathBuf;
use toxcore::tox::{
    Address, ConferenceNumber, ConferencePeerNumber, ConferenceType, Connection, FriendMessageId,
    GroupNumber, GroupPeerNumber, UserStatus,
};
use toxcore::types::{
    ConferenceId, DhtId, FileControl, FileId, FileKind, GroupChatId, GroupJoinFail, GroupModEvent,
    GroupPrivacyState, GroupRole, GroupVoiceState, LogLevel, MessageType, PublicKey,
};

/// Public key of the peer that made the change. None if Tox doesn't say.
pub type Setter = Option<PublicKey>;

/// A message for the client. `I` is the input of the app, e.g. keys.
#[derive(Debug, Clone)]
pub enum Msg<I> {
    Tox(ToxEvent),
    Input(I),
    IO(IOEvent),
    System(SystemEvent),
}

/// Tox events, with friends by key. The Tox friend numbers stay in the worker.
#[derive(Debug, Clone)]
pub enum ToxEvent {
    Message(PublicKey, MessageType, Vec<u8>),
    GroupMessage(
        GroupNumber,
        GroupPeerNumber,
        MessageType,
        Vec<u8>,
        Option<PublicKey>,
    ),
    GroupPrivateMessage(
        GroupNumber,
        GroupPeerNumber,
        MessageType,
        Vec<u8>,
        PublicKey,
    ),
    ConferenceMessage(
        ConferenceNumber,
        ConferencePeerNumber,
        MessageType,
        Vec<u8>,
        Option<PublicKey>,
    ),
    ConnectionStatus(Connection),
    /// A new Tox instance started (initial startup or reload).
    Started,
    Address(Address),
    DhtId(DhtId),
    FriendStatus(PublicKey, Connection),
    FriendName(PublicKey, String),
    FriendStatusMessage(PublicKey, String),
    FriendTyping(PublicKey, bool),
    FriendUserStatus(PublicKey, UserStatus),
    ReadReceipt(PublicKey, FriendMessageId),
    SyncMessage(PublicKey, Vec<u8>),
    CallRinging {
        friend: PublicKey,
        video: bool,
    },
    /// Friend call connected to a device call.
    CallConnected(PublicKey),
    CallEnded(PublicKey),
    MessageSent(PublicKey, FriendMessageId, InternalMessageId),
    GroupMessageSent(GroupNumber, InternalMessageId),
    ConferenceMessageSent(ConferenceNumber, InternalMessageId),
    MessageSendFailed(WindowId, InternalMessageId, SendFailure),
    FriendRequest(PublicKey, String),
    GroupInvite {
        friend: PublicKey,
        invite: Vec<u8>,
        name: String,
    },
    ConferenceInvite {
        friend: PublicKey,
        kind: ConferenceType,
        cookie: Vec<u8>,
    },
    GroupCreated(GroupNumber, GroupChatId, Option<String>),
    ConferenceCreated(ConferenceNumber, ConferenceId),
    /// Result of joining the chat of an invite: the chat, or None if Tox
    /// refused.
    InviteJoined(EventId, Option<ChatId>),
    /// Chat that Tox created for `NewChat` or `JoinChat` from a device. None if
    /// Tox refused.
    ChatMade(EventId, Option<ChatId>),
    GroupTopic(GroupNumber, String, Setter),
    GroupName(GroupNumber, String),
    ConferenceTitle(ConferenceNumber, String, Setter),
    GroupSelfJoin(GroupNumber),
    GroupJoinFail(GroupNumber, GroupJoinFail),
    GroupSelfRole(GroupNumber, GroupRole),
    GroupSettings(GroupNumber, GroupSettings),
    GroupPeerJoin(GroupNumber, GroupPeerNumber, String, GroupRole, PublicKey),
    GroupPeerLeave(GroupNumber, GroupPeerNumber),
    GroupPeerName(GroupNumber, GroupPeerNumber, String, GroupRole, PublicKey),
    GroupPeerStatus(GroupNumber, GroupPeerNumber, UserStatus),
    GroupModeration {
        group: GroupNumber,
        source: GroupPeerNumber,
        target: GroupPeerNumber,
        event: GroupModEvent,
    },
    ConferencePeerJoin(ConferenceNumber, ConferencePeerNumber, String, PublicKey),
    ConferencePeerLeave(ConferenceNumber, ConferencePeerNumber, PublicKey),
    ConferencePeerName(ConferenceNumber, ConferencePeerNumber, String, PublicKey),
    FileRecv(PublicKey, FileId, FileKind, u64, String),
    FileChunkRequest(PublicKey, FileId, u64, usize),
    FileRecvControl(PublicKey, FileId, FileControl),
    FileChunkSent(PublicKey, FileId, u64, usize),
    Log {
        level: LogLevel,
        file: String,
        line: u32,
        func: String,
        message: String,
    },
}

/// Reasons for a failed send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailure {
    /// The chat is offline or gone, or the Tox queue is full. We try again later.
    Later,
    /// Tox will never accept it: the message is invalid.
    Never,
}

#[derive(Debug, Clone)]
pub enum IOEvent {
    FileStarted(PublicKey, FileId, PathBuf, u64),
    FileChunkRead(PublicKey, FileId, u64, usize),
    FileChunkWritten(PublicKey, FileId, u64, usize),
    /// Includes the file blob ID if reading the file succeeded.
    FileFinished(PublicKey, FileId, Option<BlobId>),
    FileError(PublicKey, FileId, String),
    BlobMissing(PublicKey, BlobId),
    /// Result of keeping a blob from a device. The blob must have the ID that
    /// we asked for.
    BlobStored(PublicKey, BlobId, bool),
    /// Result of keeping a new avatar of the account.
    AvatarKept(Result<BlobId, String>),
    /// Answer of the push service.
    Pushed(Push, Outcome),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogContext {
    Global,
    Friend(PublicKey),
    Group(GroupChatId),
}

#[derive(Debug, Clone, PartialEq)]
pub enum SystemEvent {
    Tick,
    /// A signal to stop: toxxi quits as with /quit.
    Quit,
    /// Focus a chat window (for example after tapping a notification).
    Show(crate::model::WindowId),
    /// toxxi may soon be killed without warning (e.g. an app in the
    /// background): save everything now.
    Save,
    Log {
        severity: LogSeverity,
        context: LogContext,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    Tox(ToxAction),
    IO(IOAction),
    App(AppCmd),
}

#[derive(Debug, Clone, PartialEq)]
pub enum AppCmd {
    Quit,
    ReloadTox,
    Redraw,
    /// Persist application state and config.
    SaveState,
    Screenshot(String, Option<u16>, Option<u16>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum IOAction {
    SaveConfig(crate::config::Config),
    OpenFileForSending(PublicKey, FileId, PathBuf),
    OpenFileForReceiving(PublicKey, FileId, String, u64), // Filename, Size
    WriteChunk(PublicKey, FileId, u64, Vec<u8>),
    ReadChunk(PublicKey, FileId, u64, usize),
    CloseFile(PublicKey, FileId),
    /// Closes the file of a transfer either side cancelled. The partial file
    /// of a download is deleted (it can't be resumed).
    CancelFile(PublicKey, FileId),
    /// Closes a completed transfer and stores a copy in the blob directory.
    FinishFile(PublicKey, FileId),
    /// Sends a blob as a file, or reports that it's missing.
    SendBlob(PublicKey, BlobId, FileKind),
    /// Receives a blob of the given size, resuming after the part we have.
    ReceiveBlob(PublicKey, BlobId, u64),
    StoreBlob(PublicKey, BlobId),
    /// Writes events, then sends the devices the messages that carry them. This
    /// way, a device never has an event that a crash lost here. Linked profiles
    /// also send replies to the home this way.
    AppendEvents(Vec<Vec<u8>>, Vec<(PublicKey, Vec<u8>)>),
    /// Atomically persists monotonic read marks to `read_marks.bin`.
    SaveReadMarks(Vec<crate::sync::protocol::ReadMark>),
    /// Moves the event log to the named file and starts an empty log.
    SetAsideEvents(String),
    /// Sends pushes after the events before them are on disk.
    Wake(Vec<crate::sync::push::Wake>),
    /// Keeps the file at the path as a blob, the new avatar of the account.
    KeepAvatar(PathBuf),
}

#[derive(Debug, Clone, PartialEq)]
pub enum GroupSetting {
    Privacy(GroupPrivacyState),
    PeerLimit(u16),
    /// Empty for none.
    Password(String),
    TopicLock(bool),
    VoiceState(GroupVoiceState),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ToxAction {
    SendMessage(PublicKey, MessageType, Vec<u8>, InternalMessageId),
    SendGroupMessage(GroupChatId, MessageType, Vec<u8>, InternalMessageId),
    /// A new nospam (the end of our Tox ID). Friend requests to the old Tox ID
    /// don't arrive.
    SetNospam(u32),
    SendGroupPrivateMessage(
        GroupChatId,
        PublicKey,
        MessageType,
        Vec<u8>,
        InternalMessageId,
    ),
    SendConferenceMessage(ConferenceId, MessageType, Vec<u8>, InternalMessageId),
    AddFriend(Address, String), // Request message
    AcceptFriend(PublicKey),
    DeleteFriend(PublicKey),
    CreateGroup(String),
    CreateConference,
    LeaveGroup(GroupChatId),
    DeleteConference(ConferenceId),
    JoinGroup(GroupChatId, Option<String>),
    AcceptGroupInvite {
        friend: PublicKey,
        invite: Vec<u8>,
        password: Option<String>,
        /// Invite event of the account. Joining records its result there.
        recorded: Option<EventId>,
    },
    JoinConference {
        friend: PublicKey,
        cookie: Vec<u8>,
        /// Invite event of the account. Joining records its result there.
        recorded: Option<EventId>,
    },
    InviteFriendToGroup(GroupChatId, PublicKey),
    InviteFriendToConference(ConferenceId, PublicKey),
    /// `NewChat` from a device. Creates a group with this privacy and name, or
    /// a conference with this name.
    MakeChat(EventId, ChatKind, Privacy, String),
    /// `JoinChat` from a device: joins a public group by chat ID and password.
    JoinChatById(EventId, GroupChatId, Option<String>),
    SetGroupPeerIgnore(GroupChatId, PublicKey, bool),
    SetStatusMessage(String),
    SetStatusType(UserStatus),
    SetTyping(PublicKey, bool),
    SetName(String),
    /// Name of this Tox instance. The home of a linked profile shows this name
    /// for the device. Unlike `SetName`, it doesn't rename the account.
    SetDeviceName(String),
    SetGroupNickname(GroupChatId, String),
    SetGroupTopic(GroupChatId, String),
    SetGroupSetting(GroupChatId, GroupSetting),
    /// A new role for the peer, or none to kick them.
    ModerateGroupPeer(GroupChatId, PublicKey, Option<GroupRole>),
    SetConferenceTopic(ConferenceId, String),
    Bootstrap(String, u16, DhtId),
    FileSend {
        friend: PublicKey,
        kind: FileKind,
        size: u64,
        /// Filename shown to the receiving friend.
        name: String,
        path: PathBuf,
        /// ID of the transfer to resume. None for a new transfer.
        resume: Option<FileId>,
    },
    FileControl(PublicKey, FileId, FileControl),
    FileSendChunk(PublicKey, FileId, u64, Vec<u8>),
    FileSeek(PublicKey, FileId, u64),
    SyncSend(PublicKey, Vec<u8>),
    /// Answers or places the call with the friend. Once it's connected, calls
    /// the device and passes audio and video between the two calls.
    CallConnect {
        friend: PublicKey,
        device: PublicKey,
        video: bool,
    },
    CallHangUp(PublicKey),
    /// Answers or places the call with the friend on our own media. `video`
    /// turns the camera on.
    CallTake {
        friend: PublicKey,
        video: bool,
    },
    /// Turns our camera on or off in the call that we take.
    CallCamera(bool),
    /// Turns the microphone off or on.
    CallMute(bool),
    Reload(Box<crate::config::Config>),
    Save,
    Shutdown,
}

impl ToxAction {
    /// Returns true if the action changes the savedata. The worker saves the
    /// profile right after such an action, so a crash can't lose the change.
    pub fn changes_savedata(&self) -> bool {
        match self {
            Self::SetNospam(..)
            | Self::AddFriend(..)
            | Self::AcceptFriend(..)
            | Self::DeleteFriend(..)
            | Self::CreateGroup(..)
            | Self::CreateConference
            | Self::LeaveGroup(..)
            | Self::DeleteConference(..)
            | Self::JoinGroup(..)
            | Self::AcceptGroupInvite { .. }
            | Self::JoinConference { .. }
            | Self::MakeChat(..)
            | Self::JoinChatById(..)
            | Self::SetStatusMessage(..)
            | Self::SetStatusType(..)
            | Self::SetName(..)
            | Self::SetDeviceName(..)
            | Self::SetGroupNickname(..)
            | Self::SetGroupTopic(..)
            | Self::SetGroupSetting(..)
            | Self::ModerateGroupPeer(..)
            | Self::SetConferenceTopic(..)
            | Self::Save => true,
            // Tox does not persist ignored group peers in savedata.
            Self::SetGroupPeerIgnore(..)
            | Self::SendMessage(..)
            | Self::SendGroupMessage(..)
            | Self::SendGroupPrivateMessage(..)
            | Self::SendConferenceMessage(..)
            | Self::InviteFriendToGroup(..)
            | Self::InviteFriendToConference(..)
            | Self::SetTyping(..)
            | Self::Bootstrap(..)
            | Self::FileSend { .. }
            | Self::FileControl(..)
            | Self::FileSendChunk(..)
            | Self::FileSeek(..)
            | Self::SyncSend(..)
            | Self::CallConnect { .. }
            | Self::CallHangUp(..)
            | Self::CallTake { .. }
            | Self::CallCamera(..)
            | Self::CallMute(..)
            | Self::Reload(..)
            | Self::Shutdown => false,
        }
    }
}
