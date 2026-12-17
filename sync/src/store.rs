//! Local event store backed by `events.log`. Each log record is stored as
//! `[length: u32 big-endian][event bytes]`.

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use toxcore::types::PublicKey;

use crate::event::{Content, DecodeError, Event, EventId, GraphId};
use crate::protocol::{ReadMark, SessionMessage};

pub const EVENTS_FILE: &str = "events.log";
pub const READ_MARKS_FILE: &str = "read_marks.bin";
pub const MAX_EVENT: usize = 64 * 1024;
/// Upper bound on event ranks (exclusive) so `rank + 1` fits in IEEE-754
/// double-precision integers.
pub const MAX_RANK: u64 = 1 << 53;

const LENGTH: usize = size_of::<u32>();

struct Stored {
    event: Event,
    // Original serialized bytes, forwarded verbatim to preserve event IDs.
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct EventStore {
    events: HashMap<EventId, Stored>,
    graphs: HashMap<GraphId, Vec<EventId>>,
    heads: HashMap<GraphId, Vec<EventId>>,
    // Parent event IDs of the events in each graph.
    referenced: HashMap<GraphId, HashSet<EventId>>,
}

impl EventStore {
    pub fn insert(&mut self, bytes: &[u8]) -> Result<EventId, DecodeError> {
        if bytes.len() > MAX_EVENT {
            return Err(DecodeError::Deserialize("Event too long".into()));
        }
        let id = EventId::of(bytes);
        if !self.events.contains_key(&id) {
            let event = Event::decode(bytes)?;
            self.check_rank(&event)?;
            self.add(id, event, bytes.to_vec());
        }
        Ok(id)
    }

    /// Checks that the rank of an event is one more than the highest parent
    /// rank. Only parents that are here can be checked. Others may come later,
    /// because history is paged in newest first.
    fn check_rank(&self, event: &Event) -> Result<(), DecodeError> {
        let known: Vec<u64> = event
            .parents
            .iter()
            .filter_map(|parent| self.get(parent))
            .map(|parent| parent.rank)
            .collect();
        let fits = event.rank < MAX_RANK
            && match known.iter().max() {
                Some(&highest) if known.len() == event.parents.len() => event.rank == highest + 1,
                Some(&highest) => event.rank > highest,
                None => true,
            };
        if fits {
            Ok(())
        } else {
            Err(DecodeError::Deserialize(format!(
                "Rank {} does not follow parent ranks",
                event.rank
            )))
        }
    }

    pub fn create(
        &mut self,
        graph: GraphId,
        author: PublicKey,
        time: i64,
        content: Content,
    ) -> (EventId, Vec<u8>) {
        let mut parents = self.heads.get(&graph).cloned().unwrap_or_default();
        parents.sort();
        let rank = parents
            .iter()
            .filter_map(|parent| self.get(parent))
            .map(|parent| parent.rank + 1)
            .max()
            .unwrap_or(0);
        let event = Event {
            graph,
            author,
            parents,
            rank,
            time,
            content,
        };
        let bytes = event.encode();
        let id = EventId::of(&bytes);
        self.add(id, event, bytes.clone());
        (id, bytes)
    }

    fn add(&mut self, id: EventId, event: Event, bytes: Vec<u8>) {
        let heads = self.heads.entry(event.graph).or_default();
        heads.retain(|head| !event.parents.contains(head));
        let referenced = self.referenced.entry(event.graph).or_default();
        if !referenced.contains(&id) {
            heads.push(id);
        }
        referenced.extend(event.parents.iter().copied());
        self.graphs.entry(event.graph).or_default().push(id);
        self.events.insert(id, Stored { event, bytes });
    }

    pub fn get(&self, id: &EventId) -> Option<&Event> {
        self.events.get(id).map(|stored| &stored.event)
    }

    pub fn contains(&self, id: &EventId) -> bool {
        self.events.contains_key(id)
    }

    pub fn bytes(&self, id: &EventId) -> Option<&[u8]> {
        self.events.get(id).map(|stored| stored.bytes.as_slice())
    }

    #[cfg_attr(
        tokstyle,
        expect(
            tokstyle::peer_panic,
            reason = "events are append-only and IDs come from self.graphs or self.get"
        )
    )]
    fn event(&self, id: &EventId) -> &Event {
        &self.events[id].event
    }

    pub fn heads_of(&self, graph: &GraphId) -> &[EventId] {
        self.heads.get(graph).map_or(&[], Vec::as_slice)
    }

    pub fn heads(&self) -> impl Iterator<Item = (&GraphId, &[EventId])> {
        self.heads
            .iter()
            .map(|(graph, heads)| (graph, heads.as_slice()))
    }

    /// Returns the parents of events in `graph` that aren't here.
    pub fn missing(&self, graph: &GraphId) -> HashSet<EventId> {
        self.graphs
            .get(graph)
            .into_iter()
            .flatten()
            .flat_map(|id| &self.event(id).parents)
            .filter(|parent| !self.contains(parent))
            .copied()
            .collect()
    }

    /// Returns the events in `graph` with parents that aren't all here. History
    /// stops at these events, or has a gap there.
    pub fn frontier(&self, graph: &GraphId) -> Vec<(EventId, &Event)> {
        self.graphs
            .get(graph)
            .into_iter()
            .flatten()
            .map(|id| (*id, self.event(id)))
            .filter(|(_, event)| !event.parents.iter().all(|p| self.contains(p)))
            .collect()
    }

    /// Returns up to `limit` ancestors of `events`, newest (highest rank)
    /// first.
    pub fn ancestors(&self, events: &[EventId], limit: usize) -> Vec<EventId> {
        let mut queue: BinaryHeap<(u64, EventId)> = BinaryHeap::new();
        let mut seen = HashSet::new();
        let mut push = |queue: &mut BinaryHeap<_>, id: &EventId| {
            if let Some(event) = self.get(id)
                && seen.insert(*id)
            {
                queue.push((event.rank, *id));
            }
        };
        for id in events {
            for parent in self.get(id).into_iter().flat_map(|e| &e.parents) {
                push(&mut queue, parent);
            }
        }
        let mut found = Vec::new();
        while found.len() < limit
            && let Some((_, id)) = queue.pop()
        {
            for parent in &self.event(&id).parents {
                push(&mut queue, parent);
            }
            found.push(id);
        }
        found
    }

    /// Returns whether `event` is one of `heads` or an ancestor of one.
    pub fn reaches(&self, heads: &[EventId], event: &EventId) -> bool {
        let Some(rank) = self.get(event).map(|e| e.rank) else {
            return false;
        };
        let mut todo = heads.to_vec();
        let mut seen = HashSet::new();
        while let Some(id) = todo.pop() {
            if id == *event {
                return true;
            }
            // Parents have lower ranks than children. We stop below the rank of
            // `event`.
            if let Some(e) = self.get(&id)
                && e.rank > rank
                && seen.insert(id)
            {
                todo.extend(&e.parents);
            }
        }
        false
    }

    /// In the order last-writer-wins rules apply them: by rank, then ID.
    pub fn by_rank(&self, graph: &GraphId) -> Vec<(EventId, &Event)> {
        let mut ids: Vec<_> = self.graphs.get(graph).into_iter().flatten().collect();
        ids.sort_by_key(|id| (self.event(id).rank, **id));
        ids.into_iter().map(|id| (*id, self.event(id))).collect()
    }

    /// Returns events in `graph` sorted by display order: rank, effective time,
    /// and event ID. Effective time is at least the maximum effective time of
    /// all parent events to prevent clock skew from reordering history.
    pub fn graph(&self, graph: &GraphId) -> Vec<(EventId, &Event)> {
        let mut events: Vec<_> = self
            .graphs
            .get(graph)
            .into_iter()
            .flatten()
            .map(|id| (*id, self.event(id)))
            .collect();
        // Process in rank order so parent effective times are computed first.
        events.sort_by_key(|(id, event)| (event.rank, *id));
        let mut effective = HashMap::new();
        for (id, event) in &events {
            let time = event
                .parents
                .iter()
                .filter_map(|parent| effective.get(parent).copied())
                .fold(event.time, i64::max);
            effective.insert(*id, time);
        }
        #[cfg_attr(
            tokstyle,
            expect(
                tokstyle::peer_panic,
                reason = "effective map contains an entry for every event in events"
            )
        )]
        let order = |(id, event): &(EventId, &Event)| (event.rank, effective[id], *id);
        events.sort_by_key(order);
        events
    }
}

/// Reads all complete records from the event log. Truncates any partial
/// trailing record left by a crash so future appends remain aligned. Returns an
/// error on malformed length prefixes rather than silently dropping data.
pub fn read_log(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let mut data = Vec::new();
    match File::open(path) {
        Ok(mut file) => file.read_to_end(&mut data)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut records = Vec::new();
    let mut pos = 0;
    while let Some(length) = data
        .get(pos..pos + LENGTH)
        .and_then(|bytes| <[u8; LENGTH]>::try_from(bytes).ok())
    {
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_EVENT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("record of {} bytes at offset {}", length, pos),
            ));
        }
        let Some(record) = data.get(pos + LENGTH..pos + LENGTH + length) else {
            break;
        };
        records.push(record.to_vec());
        pos += LENGTH + length;
    }
    if pos < data.len() {
        OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(pos as u64)?;
    }
    Ok(records)
}

/// Appends `records` and calls `sync_data` before returning. Truncates back to
/// the original length on failure to avoid leaving a partial record in the log.
pub fn append_log(path: &Path, records: &[Vec<u8>]) -> io::Result<()> {
    let mut data = Vec::new();
    for record in records {
        let length = u32::try_from(record.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a record over 4 GiB"))?;
        data.extend(length.to_be_bytes());
        data.extend(record);
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let end = file.metadata()?.len();
    let written = file.write_all(&data).and_then(|()| file.sync_data());
    if written.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "preserve the original write error"
        )]
        let _ = file.set_len(end);
    }
    written
}

/// Loads persisted monotonic read marks from `path` (encoded as a
/// `SessionMessage::Read`). Returns an empty list if the file does not exist.
pub fn read_marks_load(path: &Path) -> io::Result<Vec<ReadMark>> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    match SessionMessage::decode(&data) {
        Ok(Some(SessionMessage::Read(marks))) => Ok(marks),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected message in read_marks file",
        )),
        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
    }
}

/// Atomically persists monotonic read marks to `path`.
pub fn read_marks_save(path: &Path, marks: &[ReadMark]) -> io::Result<()> {
    let data = SessionMessage::Read(marks.to_vec()).encode();
    let tmp = path.with_extension("bin.tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(&data)?;
        file.sync_data()?;
    }
    std::fs::rename(&tmp, path)
}
