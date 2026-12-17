//! Previews of messages in push notifications. A device asks for previews in
//! the `PushEndpoint` event.

use std::collections::VecDeque;

use tox_proto::ToxProto;
use toxcore::types::PublicKey;

use crate::event::{EventId, GraphId};

/// Length of the record that we encrypt. All previews have the same length to
/// hide how long the messages are.
pub const RECORD_SIZE: usize = 2048;

/// Delimiter after the data in the last record of a push (RFC 8188).
const DELIMITER: u8 = 2;

/// Maximum length of an encoded preview.
const MAX_SIZE: usize = RECORD_SIZE - 1;

/// Maximum length of a name in bytes. Tox has the same limit, but names that
/// aren't valid UTF-8 can get longer.
const MAX_NAME: usize = 128;

/// The new events of a chat.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
pub struct Preview {
    pub account: PublicKey,
    /// The account graph for friend requests.
    pub graph: GraphId,
    /// The newest event.
    pub event: EventId,
    /// Name of the friend or group. Empty for friend requests.
    pub chat: String,
    /// Sorted from oldest to newest.
    pub lines: VecDeque<Line>,
    /// Number of unread messages in the account, without those in muted chats.
    pub unread: u64,
}

/// An event in a `Preview`.
#[derive(Debug, Clone, PartialEq, Eq, ToxProto)]
pub struct Line {
    /// Tag of the event content. For missed calls, this is the tag of
    /// `CallEnded`.
    pub kind: u32,
    /// Name of the sender. Empty for friends and for actions.
    pub sender: String,
    /// Text of the message. For files and invites, this is the name.
    pub text: String,
    pub time: i64,
    /// True for calls with video.
    pub video: bool,
}

impl Preview {
    /// Returns the record to encrypt: the preview, a delimiter and padding. If
    /// the preview is too long, we leave out the oldest lines. If the newest
    /// line is too long by itself, we cut its text.
    pub fn record(mut self) -> Vec<u8> {
        cut(&mut self.chat, MAX_NAME);
        for line in &mut self.lines {
            cut(&mut line.sender, MAX_NAME);
        }
        while self.lines.len() > 1 && self.excess() > 0 {
            self.lines.pop_front();
        }
        let excess = self.excess();
        if let Some(line) = self.lines.front_mut() {
            let size = line.text.len().saturating_sub(excess);
            cut(&mut line.text, size);
        }
        let mut record = self.encode();
        record.push(DELIMITER);
        record.resize(RECORD_SIZE, 0);
        record
    }

    /// Returns the number of bytes that don't fit.
    fn excess(&self) -> usize {
        self.encode().len().saturating_sub(MAX_SIZE)
    }

    #[expect(clippy::expect_used, reason = "writing to memory can't fail")]
    fn encode(&self) -> Vec<u8> {
        tox_proto::serialize(self).expect("previews always encode")
    }
}

/// Cuts `text` to at most `size` bytes without splitting a character.
fn cut(text: &mut String, size: usize) {
    while text.len() > size {
        text.pop();
    }
}
