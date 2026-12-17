//! Facts from Tox about the account, friends, chats and chat peers. Each fact
//! is a value of a subject. A wish is a fact that a device wants to be true.

use std::collections::HashMap;

use tox_proto::ToxProto;
use toxcore::types::PublicKey;

use crate::event::{BlobId, ChatId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ToxProto)]
#[repr(u8)]
pub enum Subject {
    Account = 0,
    Friend(PublicKey) = 1,
    Chat(ChatId) = 2,
    Peer { chat: ChatId, pk: PublicKey } = 3,
}

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum UserStatus {
    Online = 0,
    Away = 1,
    Busy = 2,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum Connection {
    None = 0,
    Tcp = 1,
    Udp = 2,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum Role {
    Founder = 0,
    Moderator = 1,
    User = 2,
    Observer = 3,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum Privacy {
    Public = 0,
    Private = 1,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum VoiceState {
    Everyone = 0,
    Moderators = 1,
    Founder = 2,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

/// State of a friend call on the home device.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum CallState {
    None = 0,
    /// Ringing on the home device. A device can answer it.
    Ringing {
        video: bool,
    } = 1,
    /// In progress through one of the account devices.
    Answered = 2,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

/// Variant discriminants are the kinds on the wire. A subject has at most one
/// value of each kind.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum Value {
    Name(String) = 0,
    StatusMessage(String) = 1,
    Status(UserStatus) = 2,
    Connection(Connection) = 3,
    Typing(bool) = 4,
    Topic(String) = 5,
    Role(Role) = 6,
    Privacy(Privacy) = 7,
    PeerLimit(u32) = 8,
    /// Empty for none.
    Password(String) = 9,
    TopicLock(bool) = 10,
    VoiceState(VoiceState) = 11,
    Joined(bool) = 12,
    /// Custom nickname for this chat, if set.
    SelfName(String) = 13,
    Present(bool) = 14,
    Address(Vec<u8>) = 15,
    Call(CallState) = 16,
    /// True if the home device connects devices to the account calls.
    CallRelay(bool) = 17,
    /// Self public key in a group (distinct from the Tox account key).
    SelfKey(PublicKey) = 18,
    /// None for no avatar.
    Avatar(Option<BlobId>) = 19,
    /// Time a friend was last online, in ms since the epoch. Only for friends
    /// that are offline.
    LastOnline(u64) = 20,
    /// Unrecognized variant from a newer protocol version, preserved verbatim.
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

/// Returns true for persistent facts stored as events. Transient live facts are
/// exchanged only during active sync sessions.
pub fn is_kept(subject: &Subject, value: &Value) -> bool {
    !matches!(
        (subject, value),
        (Subject::Peer { .. }, _)
            | (
                _,
                Value::Connection(_)
                    | Value::Typing(_)
                    | Value::Present(_)
                    | Value::Call(_)
                    | Value::CallRelay(_)
                    | Value::LastOnline(_)
            )
            | (Subject::Friend(_), Value::Status(_))
    )
}

/// Returns true if a device may wish for `value`, i.e. the home device can make
/// Tox match it.
pub fn is_wishable(subject: &Subject, value: &Value) -> bool {
    match subject {
        Subject::Account => matches!(
            value,
            Value::Name(_) | Value::StatusMessage(_) | Value::Status(_) | Value::Avatar(_)
        ),
        Subject::Chat(ChatId::Conference(_)) => {
            matches!(value, Value::Name(_) | Value::Joined(false))
        }
        Subject::Chat(ChatId::Group(_)) => matches!(
            value,
            Value::Topic(_)
                | Value::Privacy(_)
                | Value::PeerLimit(_)
                | Value::Password(_)
                | Value::TopicLock(_)
                | Value::VoiceState(_)
                | Value::Joined(false)
                | Value::SelfName(_)
        ),
        Subject::Peer {
            chat: ChatId::Group(_),
            ..
        } => matches!(value, Value::Role(_) | Value::Present(false)),
        Subject::Friend(_) | Subject::Peer { .. } => false,
    }
}

/// Values of each subject. A subject has at most one value per kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts(HashMap<Subject, Vec<Value>>);

impl Facts {
    pub fn of(&self, subject: &Subject) -> &[Value] {
        self.0.get(subject).map_or(&[], Vec::as_slice)
    }

    /// Returns the first value of `subject` that `pick` takes.
    pub fn find<'a, T>(
        &'a self,
        subject: &Subject,
        pick: impl Fn(&'a Value) -> Option<T>,
    ) -> Option<T> {
        self.of(subject).iter().find_map(pick)
    }

    pub fn name(&self, subject: &Subject) -> Option<&str> {
        self.find(subject, |value| match value {
            Value::Name(name) => Some(name.as_str()),
            Value::StatusMessage(_)
            | Value::Status(_)
            | Value::Connection(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => None,
        })
    }

    pub fn call(&self, subject: &Subject) -> Option<&CallState> {
        self.find(subject, |value| match value {
            Value::Call(state) => Some(state),
            Value::Name(_)
            | Value::StatusMessage(_)
            | Value::Status(_)
            | Value::Connection(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => None,
        })
    }

    /// Returns how `subject` is connected, if the facts say.
    pub fn connection(&self, subject: &Subject) -> Option<&Connection> {
        self.find(subject, |value| match value {
            Value::Connection(connection) => Some(connection),
            Value::Name(_)
            | Value::StatusMessage(_)
            | Value::Status(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => None,
        })
    }

    /// Returns when `subject` was last online, in ms since the epoch.
    pub fn last_online(&self, subject: &Subject) -> Option<u64> {
        self.find(subject, |value| match value {
            Value::LastOnline(time) => Some(*time),
            Value::Name(_)
            | Value::StatusMessage(_)
            | Value::Status(_)
            | Value::Connection(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::Unknown { .. } => None,
        })
    }

    pub fn subjects(&self) -> impl Iterator<Item = &Subject> {
        self.0.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Subject, &Value)> {
        self.0
            .iter()
            .flat_map(|(subject, values)| values.iter().map(move |value| (subject, value)))
    }

    /// Sets a value. Returns true if it changed anything.
    pub fn set(&mut self, subject: Subject, value: Value) -> bool {
        let values = self.0.entry(subject).or_default();
        match values.iter_mut().find(|v| v.kind() == value.kind()) {
            Some(old) if *old == value => false,
            Some(old) => {
                *old = value;
                true
            }
            None => {
                values.push(value);
                true
            }
        }
    }

    /// Updates live facts. `Present(false)` drops a subject.
    pub fn update(&mut self, facts: impl IntoIterator<Item = (Subject, Value)>) {
        for (subject, value) in facts {
            if value == Value::Present(false) {
                self.0.remove(&subject);
            } else {
                self.set(subject, value);
            }
        }
    }

    /// Computes the diff from `self` to `now` for updating a remote device.
    pub fn changes(&self, now: &Facts) -> Vec<(Subject, Value)> {
        let mut changes: Vec<(Subject, Value)> = now
            .iter()
            .filter(|(subject, value)| !self.of(subject).contains(value))
            .map(|(subject, value)| (*subject, value.clone()))
            .collect();
        changes.extend(
            self.subjects()
                .filter(|subject| !now.0.contains_key(subject))
                .map(|subject| (*subject, Value::Present(false))),
        );
        changes
    }
}
