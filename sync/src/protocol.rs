//! The messages two devices exchange in a sync session.

use crate::event::{BlobId, EventId, GraphId};
use crate::fact::{Subject, Value};
use sha2::{Digest, Sha256};
use tox_proto::ToxProto;
use toxcore::types::{FileKind, PublicKey};

pub use crate::event::DecodeError;

pub const VERSION: u64 = 1;

/// File kind for blob transfers: the number of the sync packet ID.
pub const BLOB_FILE_KIND: FileKind = FileKind(crate::frame::PACKET_ID as u32);

/// Features that a device offers in `Hello`. Unknown bits are kept, so features
/// of newer devices pass through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ToxProto)]
#[tox(flat)]
pub struct Features(u64);

impl Features {
    pub const NONE: Self = Self(0);
    pub const ACCOUNT_SYNC: Self = Self(1);

    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Equal on two devices exactly when they have the same heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ToxProto)]
#[tox(flat)]
pub struct HeadsDigest(pub [u8; 32]);

impl HeadsDigest {
    pub fn of(heads: &[EventId]) -> Self {
        let mut heads = heads.to_vec();
        heads.sort();
        let mut hash = Sha256::new();
        for head in heads {
            hash.update(head.0);
        }
        Self(hash.finalize().into())
    }
}

/// Request from a device about a friend call.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum CallAction {
    /// Answer or place the call, then relay audio/video by having the home
    /// device call this device once connected.
    Connect { video: bool } = 0,
    /// Ends the call. Declines a ringing call.
    HangUp = 1,
    #[tox(catch_all)]
    Unknown { discriminant: u32, data: Vec<u8> },
}

/// A monotonic read marker for a single graph. Merged by `max (rank, event)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ToxProto)]
pub struct ReadMark {
    pub graph: GraphId,
    pub rank: u64,
    pub event: EventId,
}

/// Variant discriminants are the tags on the wire.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
#[repr(u8)]
pub enum SessionMessage {
    Hello {
        version: u64,
        features: Features,
    } = 0,
    Summary(Vec<(GraphId, HeadsDigest)>) = 1,
    Heads {
        graph: GraphId,
        heads: Vec<EventId>,
    } = 2,
    Want(Vec<EventId>) = 3,
    /// Serialized event records.
    Events(Vec<Vec<u8>>) = 4,
    /// Requests up to `limit` ancestors of `before` in reverse rank order.
    History {
        graph: GraphId,
        before: Vec<EventId>,
        limit: u64,
    } = 5,
    /// Asks for a blob. The blob comes as a file transfer with the blob ID as
    /// file ID.
    WantBlob(BlobId) = 6,
    NoBlob(BlobId) = 7,
    /// Live facts, which aren't stored. If `all` is set, this has every live
    /// fact.
    Facts {
        facts: Vec<(Subject, Value)>,
        all: bool,
    } = 8,
    /// Request from a device about the account call with `friend`.
    Call {
        friend: PublicKey,
        action: CallAction,
    } = 9,
    /// Monotonic read-up-to marks, merged by `max (rank, event)` per graph.
    Read(Vec<ReadMark>) = 10,
    /// Unrecognized message variant from a newer protocol version (ignored).
    #[tox(catch_all)]
    Unknown {
        discriminant: u32,
        data: Vec<u8>,
    },
}

impl SessionMessage {
    pub fn hello(features: Features) -> Self {
        Self::Hello {
            version: VERSION,
            features,
        }
    }

    #[expect(clippy::expect_used, reason = "writing to memory can't fail")]
    pub fn encode(&self) -> Vec<u8> {
        tox_proto::serialize(self).expect("session messages always encode")
    }

    /// `Ok(None)` for messages this version doesn't know.
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, DecodeError> {
        Ok(match tox_proto::deserialize_exact(bytes)? {
            Self::Unknown { .. } => None,
            message @ (Self::Hello { .. }
            | Self::Summary(_)
            | Self::Heads { .. }
            | Self::Want(_)
            | Self::Events(_)
            | Self::History { .. }
            | Self::WantBlob(_)
            | Self::NoBlob(_)
            | Self::Facts { .. }
            | Self::Call { .. }
            | Self::Read(_)) => Some(message),
        })
    }
}
