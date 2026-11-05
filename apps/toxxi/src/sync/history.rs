//! toxxi's conversation messages recorded as events.

use chrono::{DateTime, FixedOffset};
use regex::Regex;
use toxcore::types::{MessageType, PublicKey};

use super::event::{Content, EventId, GraphId};
use super::fact::Role;
use super::store::EventStore;
use crate::model::{
    InternalMessageId, Message, MessageContent, MessageStatus, SYSTEM_SENDER, WindowId,
};
use crate::text;

pub fn graph_of(account: &PublicKey, window_id: WindowId) -> Option<GraphId> {
    match window_id {
        WindowId::Friend(pk) => Some(GraphId::friend(account, &pk)),
        WindowId::Group(id) => Some(GraphId::group(&id)),
        WindowId::Conference(id) => Some(GraphId::conference(&id)),
        WindowId::Console | WindowId::Logs | WindowId::Files => None,
    }
}

/// Progress of a message. It only moves forward. A file transfer is `Sent` once
/// it has ended, either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Created,
    Sent,
    Delivered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub id: EventId,
    stage: Stage,
}

impl Recorded {
    pub fn new(id: EventId, window_id: WindowId, msg: &Message) -> Self {
        Self {
            id,
            stage: stage(window_id, msg),
        }
    }
}

fn stage(window_id: WindowId, msg: &Message) -> Stage {
    match (&msg.content, msg.status) {
        (
            MessageContent::FileTransfer { .. },
            MessageStatus::Failed | MessageStatus::Received | MessageStatus::Sent(_),
        ) => Stage::Sent,
        (MessageContent::FileTransfer { .. }, _) => Stage::Created,
        // Group messages have no receipts; they're Received once sent.
        (_, MessageStatus::Received) if msg.is_self => match window_id {
            WindowId::Friend(_) => Stage::Delivered,
            WindowId::Console
            | WindowId::Group(_)
            | WindowId::Conference(_)
            | WindowId::Logs
            | WindowId::Files => Stage::Sent,
        },
        (_, MessageStatus::Sent(_)) if msg.is_self => Stage::Sent,
        _ => Stage::Created,
    }
}

fn reached(msg: &Message, id: EventId, stage: Stage) -> Content {
    match (&msg.content, stage) {
        (MessageContent::FileTransfer { blob, .. }, _) => {
            let ok = msg.status != MessageStatus::Failed;
            Content::FileEnded {
                file: id,
                ok,
                blob: blob.filter(|_| ok),
            }
        }
        (_, Stage::Delivered) => Content::Delivered { intent: id },
        _ => Content::Sent { intent: id },
    }
}

/// Returns the event for a new `msg`. Text messages are recorded as `bytes` if
/// given, or else as the text.
pub fn created(window_id: WindowId, msg: &Message, bytes: Option<Vec<u8>>) -> Option<Content> {
    let message = |text: &String| bytes.unwrap_or_else(|| text.as_bytes().to_vec());
    match &msg.content {
        MessageContent::FileTransfer {
            file_id,
            name,
            size,
            is_incoming,
            blob,
            ..
        } => Some(Content::File {
            sender: msg.sender.clone(),
            file_id: *file_id,
            name: name.clone(),
            size: *size,
            incoming: *is_incoming,
            blob: *blob,
        }),
        MessageContent::Text(text) if msg.privately.is_some() => {
            let peer = msg.privately?;
            let (sender, message, kind) = (msg.sender.clone(), message(text), msg.message_type);
            Some(if msg.is_self {
                Content::SendPrivately {
                    to: peer,
                    sender,
                    message,
                    kind,
                }
            } else {
                Content::ReceivedPrivately {
                    from: peer,
                    sender,
                    message,
                    kind,
                }
            })
        }
        MessageContent::Text(text) if msg.is_self => Some(Content::Send {
            sender: msg.sender.clone(),
            message: message(text),
            kind: msg.message_type,
        }),
        MessageContent::Text(text) if msg.is_system() => {
            Some(Content::Notice { text: text.clone() })
        }
        MessageContent::Text(text) => Some(Content::Received {
            // In friend chats, the sender is the friend.
            from: match window_id {
                WindowId::Friend(_) => None,
                WindowId::Console
                | WindowId::Group(_)
                | WindowId::Conference(_)
                | WindowId::Logs
                | WindowId::Files => msg.sender_pk,
            },
            sender: msg.sender.clone(),
            message: message(text),
            kind: msg.message_type,
        }),
        MessageContent::List(_) => None,
    }
}

/// Account, author and time for writing events.
pub struct Writing {
    pub account: PublicKey,
    /// The account, or a device of it.
    pub author: PublicKey,
    pub time: i64,
}

/// Creates the events for whatever is new about `msg` since `recorded`, and
/// returns their encodings. A new message is recorded as `content`.
pub fn record(
    store: &mut EventStore,
    writing: &Writing,
    window_id: WindowId,
    msg: &Message,
    recorded: Option<Recorded>,
    content: impl FnOnce() -> Option<Content>,
) -> (Option<Recorded>, Vec<Vec<u8>>) {
    let mut records = Vec::new();
    let Some(graph) = graph_of(&writing.account, window_id) else {
        return (None, records);
    };
    let (id, from) = match recorded {
        Some(recorded) => (recorded.id, recorded.stage),
        None => {
            let Some(content) = content() else {
                return (None, records);
            };
            let (id, bytes) = store.create(
                graph,
                writing.author,
                msg.timestamp.timestamp_millis(),
                content,
            );
            records.push(bytes);
            (id, Stage::Created)
        }
    };
    let to = stage(window_id, msg);
    for step in [Stage::Sent, Stage::Delivered] {
        if from < step && step <= to {
            records.push(
                store
                    .create(graph, writing.author, writing.time, reached(msg, id, step))
                    .1,
            );
        }
    }
    (
        Some(Recorded {
            id,
            stage: from.max(to),
        }),
        records,
    )
}

/// Returns the text of a notice line for an event in a chat.
fn notice_text(content: &Content) -> Option<String> {
    Some(match content {
        Content::Notice { text } => text.clone(),
        Content::Refused { reason, .. } => reason.clone(),
        Content::PeerJoined { name, .. } => format!("* {name} joined the group"),
        Content::PeerLeft { name, .. } => format!("* {name} left the group"),
        Content::PeerRenamed { old, name, .. } => format!("* {old} is now known as {name}"),
        Content::TopicSet { name, topic, .. } if name.is_empty() => {
            format!("* Topic changed to: {topic}")
        }
        Content::TopicSet { name, topic, .. } => format!("* {name} changed the topic to: {topic}"),
        Content::TitleSet { name, title, .. } if name.is_empty() => {
            format!("* Title changed to: {title}")
        }
        Content::TitleSet { name, title, .. } => format!("* {name} changed the title to: {title}"),
        Content::Moderated {
            name,
            peer_name,
            role,
            ..
        } => {
            let role = match role {
                None => None,
                Some(Role::Founder) => Some("the founder"),
                Some(Role::Moderator) => Some("a moderator"),
                Some(Role::User) => Some("a user"),
                Some(Role::Observer) => Some("an observer"),
                Some(Role::Unknown { .. }) => return None,
            };
            match (name.as_str(), role) {
                ("", None) => format!("* {peer_name} was kicked"),
                ("", Some(role)) => format!("* {peer_name} was made {role}"),
                (by, None) => format!("* {by} kicked {peer_name}"),
                (by, Some(role)) => format!("* {by} made {peer_name} {role}"),
            }
        }
        Content::Received { .. }
        | Content::Send { .. }
        | Content::Sent { .. }
        | Content::Delivered { .. }
        | Content::File { .. }
        | Content::FileEnded { .. }
        | Content::FileAnswered { .. }
        | Content::Call { .. }
        | Content::CallEnded { .. }
        | Content::ReceivedPrivately { .. }
        | Content::SendPrivately { .. }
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
        | Content::Unknown { .. } => return None,
    })
}

/// Things that we need to show the events of a conversation as messages.
pub struct Viewer {
    pub me: PublicKey,
    /// In friend chats, the friend.
    pub friend: Option<PublicKey>,
    pub offset: FixedOffset,
    pub patterns: Vec<Regex>,
}

impl Viewer {
    fn highlighted(&self, text: &str) -> bool {
        self.patterns.iter().any(|re| re.is_match(text))
    }
}

/// Returns the message that an event adds, if it adds a new one instead of
/// changing another.
pub fn message_of(
    viewer: &Viewer,
    internal_id: InternalMessageId,
    time: i64,
    content: Content,
) -> Option<Message> {
    let base = Message {
        internal_id,
        sender: SYSTEM_SENDER.to_owned(),
        sender_pk: None,
        is_self: false,
        content: MessageContent::Text(String::new()),
        timestamp: DateTime::from_timestamp_millis(time)
            .unwrap_or_default()
            .with_timezone(&viewer.offset),
        status: MessageStatus::Incoming,
        message_type: MessageType::Normal,
        highlighted: false,
        privately: None,
    };
    match content {
        Content::Received {
            from,
            sender,
            message,
            kind,
        } => {
            let text = text::of(&message);
            Some(Message {
                sender,
                sender_pk: from.or(viewer.friend),
                highlighted: viewer.highlighted(&text),
                content: MessageContent::Text(text),
                message_type: kind,
                ..base
            })
        }
        Content::Send {
            sender,
            message,
            kind,
        } => Some(Message {
            sender,
            sender_pk: Some(viewer.me),
            is_self: true,
            content: MessageContent::Text(text::of(&message)),
            status: MessageStatus::Pending,
            message_type: kind,
            ..base
        }),
        Content::ReceivedPrivately {
            from,
            sender,
            message,
            kind,
        } => {
            let text = text::of(&message);
            Some(Message {
                sender,
                sender_pk: Some(from),
                highlighted: viewer.highlighted(&text),
                content: MessageContent::Text(text),
                message_type: kind,
                privately: Some(from),
                ..base
            })
        }
        Content::SendPrivately {
            to,
            sender,
            message,
            kind,
        } => Some(Message {
            sender,
            sender_pk: Some(viewer.me),
            is_self: true,
            content: MessageContent::Text(text::of(&message)),
            status: MessageStatus::Pending,
            message_type: kind,
            privately: Some(to),
            ..base
        }),
        Content::Notice { .. }
        | Content::PeerJoined { .. }
        | Content::PeerLeft { .. }
        | Content::PeerRenamed { .. }
        | Content::TopicSet { .. }
        | Content::TitleSet { .. }
        | Content::Moderated { .. }
        | Content::Refused { .. } => notice_text(&content).map(|text| Message {
            highlighted: viewer.highlighted(&text),
            content: MessageContent::Text(text),
            ..base
        }),
        Content::File {
            sender,
            file_id,
            name,
            size,
            incoming,
            blob,
        } => Some(Message {
            sender,
            sender_pk: if incoming {
                viewer.friend
            } else {
                Some(viewer.me)
            },
            is_self: !incoming,
            content: MessageContent::FileTransfer {
                file_id,
                name,
                size,
                progress: 0.0,
                speed: String::new(),
                is_incoming: incoming,
                blob,
            },
            status: if incoming {
                MessageStatus::Incoming
            } else {
                MessageStatus::Pending
            },
            ..base
        }),
        Content::Sent { .. }
        | Content::Delivered { .. }
        | Content::FileEnded { .. }
        | Content::FileAnswered { .. }
        | Content::Call { .. }
        | Content::CallEnded { .. }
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
        | Content::Unknown { .. } => None,
    }
}
