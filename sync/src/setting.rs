//! Account settings for the account itself or for conversations. Every device
//! has the same settings. See account-sync.md.

use tox_proto::ToxProto;
pub use tox_proto::{Kept, Variant};

use crate::event::GraphId;

/// Maximum size of an encoded setting, because every device keeps all settings.
pub const MAX_SETTING: usize = 1024;

/// Scope of a setting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToxProto)]
#[repr(u8)]
pub enum Scope {
    Account = 0,
    /// Conversation of the account with this graph.
    Conversation(GraphId) = 1,
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

/// Variant discriminants are the kinds on the wire. A scope has at most one
/// setting of each kind.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[tox(lenient)]
#[repr(u8)]
pub enum Setting {
    Mute(Mute) = 0,
    PictureFormat(PictureFormat) = 1,
    /// Setting of an unknown kind, or one that doesn't decode. We keep and pass
    /// on such settings without acting on them.
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

/// Returns true if the encoding of `setting` is at most `MAX_SETTING` bytes.
pub fn fits(setting: &Kept<Setting>) -> bool {
    tox_proto::serialize(setting).is_ok_and(|bytes| bytes.len() <= MAX_SETTING)
}

/// The conversation doesn't notify until `until` (ms since the Unix epoch), or
/// ever if it's None, except for messages that mention the account if
/// `mentions`.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
pub struct Mute {
    pub until: Option<u64>,
    pub mentions: bool,
}

/// Pictures sent in the conversation are encoded as `format`.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
pub struct PictureFormat {
    pub format: PictureEncoding,
}

/// Encodings for pictures sent in a conversation.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum PictureEncoding {
    /// As they were taken or chosen.
    Original = 0,
    /// As lossless QOI.
    Qoi = 1,
    #[tox(catch_all)]
    Unknown { discriminant: u32, data: Vec<u8> },
}
