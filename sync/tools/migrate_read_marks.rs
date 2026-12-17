//! Offline tool to strip legacy `ReadUpTo` events from `$account` in an
//! `events.log` file and emit the compacted log + extracted read marks.
//!
//! Usage:
//!   tox_sync_migrate <input_events.log> <output_events.log> [output_read_marks.bin]
//!
//! Identifies the `$account` graph automatically (the graph containing
//! `ReadUpTo` / `Device` / `WantFriend` events) and verifies that every record
//! in the compacted output decodes and inserts cleanly into an `EventStore`.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process;

use tox_sync::event::{Content, Event, GraphId};
use tox_sync::migrate::strip_account_read_up_to;
use tox_sync::protocol::SessionMessage;
use tox_sync::store::{EventStore, append_log, read_log};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        eprintln!(
            "usage: {} <input_events.log> <output_events.log> [output_read_marks.bin]",
            args[0]
        );
        process::exit(2);
    }
    let input = Path::new(&args[1]);
    let output = Path::new(&args[2]);
    let marks_out = args.get(3).map(Path::new);

    let records = read_log(input).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {e}", input.display());
        process::exit(1);
    });

    // Identify the $account graph by counting ReadUpTo / Device / WantFriend events.
    let mut scores: HashMap<GraphId, usize> = HashMap::new();
    for raw in &records {
        if let Ok(ev) = Event::decode(raw)
            && matches!(
                ev.content,
                Content::ReadUpTo { .. } | Content::Device { .. } | Content::WantFriend { .. }
            )
        {
            *scores.entry(ev.graph).or_default() += 1;
        }
    }
    let Some((account, _)) = scores.into_iter().max_by_key(|(_, n)| *n) else {
        eprintln!("no $account graph found in {}", input.display());
        process::exit(1);
    };

    let result = strip_account_read_up_to(&records, &account);

    // Verify the migrated log loads cleanly before writing.
    let mut check = EventStore::default();
    for rec in &result.records {
        if let Err(e) = check.insert(rec) {
            eprintln!("verification failed on compacted record: {e}");
            process::exit(1);
        }
    }

    if output.exists()
        && let Err(e) = fs::remove_file(output)
    {
        eprintln!("failed to replace {}: {e}", output.display());
        process::exit(1);
    }
    if let Err(e) = append_log(output, &result.records) {
        eprintln!("failed to write {}: {e}", output.display());
        process::exit(1);
    }

    if let Some(marks_path) = marks_out {
        let encoded = SessionMessage::Read(result.read_marks.clone()).encode();
        if let Err(e) = fs::write(marks_path, encoded) {
            eprintln!("failed to write {}: {e}", marks_path.display());
            process::exit(1);
        }
    }

    let before_bytes: usize = records.iter().map(Vec::len).sum();
    let after_bytes: usize = result.records.iter().map(Vec::len).sum();
    println!(
        "migrated {}: stripped {} ReadUpTo events, kept {} $account events, extracted {} read marks ({} -> {} payload bytes)",
        input.display(),
        result.stripped_read_events,
        result.kept_account_events,
        result.read_marks.len(),
        before_bytes,
        after_bytes,
    );
}
