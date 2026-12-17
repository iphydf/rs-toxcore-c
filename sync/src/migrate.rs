//! Offline migration helpers for compacting legacy `events.log` files.
//!
//! Specifically, extracts legacy `Content::ReadUpTo` events from `$account`
//! into monotonic [`ReadMark`] entries and re-chains the remaining `$account`
//! events while preserving their causal partial order and internal event ID
//! references (`AnswerInvite`, `InviteJoined`, `ChatJoined`, `Refused`).
//! Conversation graphs are preserved byte-for-byte.

use std::collections::{BTreeSet, HashMap};

use crate::event::{Content, Event, EventId, GraphId};
use crate::protocol::ReadMark;
use crate::session;
use crate::store::EventStore;

/// Result of migrating a raw `events.log` record list.
#[derive(Debug, Clone)]
pub struct MigrationResult {
    /// New `events.log` records (all conversation graphs verbatim, `$account`
    /// compacted without `ReadUpTo`).
    pub records: Vec<Vec<u8>>,
    /// Extracted monotonic read marks (one per chat, sorted by `graph`).
    pub read_marks: Vec<ReadMark>,
    /// Number of `ReadUpTo` events removed from `$account`.
    pub stripped_read_events: usize,
    /// Number of non-`ReadUpTo` events retained in `$account`.
    pub kept_account_events: usize,
    /// Mapping from old `$account` event IDs to new compacted event IDs.
    pub id_map: HashMap<EventId, EventId>,
}

/// Strips `Content::ReadUpTo` from `account` and re-chains the remaining
/// `$account` events in causal order. All other graphs are kept byte-for-byte.
pub fn strip_account_read_up_to(records: &[Vec<u8>], account: &GraphId) -> MigrationResult {
    let mut store = EventStore::default();
    let mut other_records = Vec::new();
    for raw in records {
        if let Ok(id) = store.insert(raw)
            && let Some(ev) = store.get(&id)
            && ev.graph != *account
        {
            other_records.push(raw.clone());
        }
    }

    let ordered = store.graph(account);
    let mut read_map: HashMap<GraphId, (u64, EventId)> = HashMap::new();
    let mut id_map: HashMap<EventId, EventId> = HashMap::new();
    let mut rank_map: HashMap<EventId, u64> = HashMap::new();
    // For each old event ID in `$account`, the set of nearest kept ancestors
    // (using new EventIds). For a kept event this is `{new_id}`; for a dropped
    // `ReadUpTo` event this is the union of its parents' nearest kept sets.
    let mut nearest_kept: HashMap<EventId, BTreeSet<EventId>> = HashMap::new();

    let mut account_records = Vec::new();
    let mut stripped_read_events = 0usize;

    for (old_id, event) in ordered {
        if let Content::ReadUpTo {
            graph,
            rank,
            event: read_event,
        } = &event.content
        {
            let _ = session::merge_read(
                &[ReadMark {
                    graph: *graph,
                    rank: *rank,
                    event: *read_event,
                }],
                &mut read_map,
            );
            let mut inherited = BTreeSet::new();
            for p in &event.parents {
                if let Some(kept) = nearest_kept.get(p) {
                    inherited.extend(kept.iter().copied());
                }
            }
            nearest_kept.insert(old_id, inherited);
            stripped_read_events = stripped_read_events.saturating_add(1);
            continue;
        }

        let mut parents_set = BTreeSet::new();
        for p in &event.parents {
            if let Some(kept) = nearest_kept.get(p) {
                parents_set.extend(kept.iter().copied());
            }
        }
        let parents: Vec<EventId> = parents_set.into_iter().collect();
        let rank = parents
            .iter()
            .filter_map(|p| rank_map.get(p).copied())
            .map(|r| r.saturating_add(1))
            .max()
            .unwrap_or(0);

        let content = remap_content(event.content.clone(), &id_map);
        let new_event = Event {
            graph: event.graph,
            author: event.author,
            parents,
            rank,
            time: event.time,
            content,
        };
        let bytes = new_event.encode();
        let new_id = EventId::of(&bytes);

        id_map.insert(old_id, new_id);
        rank_map.insert(new_id, rank);
        let mut self_set = BTreeSet::new();
        self_set.insert(new_id);
        nearest_kept.insert(old_id, self_set);
        account_records.push(bytes);
    }

    let kept_account_events = account_records.len();
    let mut records_out = account_records;
    records_out.extend(other_records);

    let mut read_marks: Vec<ReadMark> = read_map
        .into_iter()
        .map(|(graph, (rank, event))| ReadMark { graph, rank, event })
        .collect();
    read_marks.sort_by_key(|m| m.graph.0);

    MigrationResult {
        records: records_out,
        read_marks,
        stripped_read_events,
        kept_account_events,
        id_map,
    }
}

fn remap_content(content: Content, id_map: &HashMap<EventId, EventId>) -> Content {
    match content {
        Content::AnswerInvite {
            invite,
            join,
            password,
        } => Content::AnswerInvite {
            invite: id_map.get(&invite).copied().unwrap_or(invite),
            join,
            password,
        },
        Content::InviteJoined {
            invite,
            chat,
            needs_password,
        } => Content::InviteJoined {
            invite: id_map.get(&invite).copied().unwrap_or(invite),
            chat,
            needs_password,
        },
        Content::ChatJoined { intent, chat } => Content::ChatJoined {
            intent: id_map.get(&intent).copied().unwrap_or(intent),
            chat,
        },
        Content::Refused { event, reason } => Content::Refused {
            event: id_map.get(&event).copied().unwrap_or(event),
            reason,
        },
        other @ (Content::Send { .. }
        | Content::Sent { .. }
        | Content::Delivered { .. }
        | Content::Received { .. }
        | Content::Notice { .. }
        | Content::File { .. }
        | Content::FileEnded { .. }
        | Content::FileAnswered { .. }
        | Content::Call { .. }
        | Content::CallEnded { .. }
        | Content::SendPrivately { .. }
        | Content::ReceivedPrivately { .. }
        | Content::PeerJoined { .. }
        | Content::PeerLeft { .. }
        | Content::PeerRenamed { .. }
        | Content::TopicSet { .. }
        | Content::TitleSet { .. }
        | Content::Moderated { .. }
        | Content::WantFriend { .. }
        | Content::UnwantFriend { .. }
        | Content::ReadUpTo { .. }
        | Content::MergeChat { .. }
        | Content::RelayBot { .. }
        | Content::Fact { .. }
        | Content::Want { .. }
        | Content::FriendRequest { .. }
        | Content::ChatInvite { .. }
        | Content::Setting { .. }
        | Content::ClearSetting { .. }
        | Content::Device { .. }
        | Content::DeviceGone { .. }
        | Content::NewChat { .. }
        | Content::JoinChat { .. }
        | Content::InviteToChat { .. }
        | Content::PushEndpoint { .. }
        | Content::DeviceInfo { .. }
        | Content::Unknown { .. }) => other,
    }
}
