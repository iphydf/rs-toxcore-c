//! Cross-language scale benchmark matching `hs-toxsync/test/Tox/Sync/Scale.hs`.
use std::collections::HashSet;
use std::time::Instant;

use tox_sync::account::AccountState;
use tox_sync::event::{Content, Event, EventId, GraphId};
use tox_sync::fact::{Subject, Value};
use tox_sync::protocol::{Features, SessionMessage};
use tox_sync::replica::Replica;
use tox_sync::session;
use tox_sync::store::EventStore;
use toxcore::types::{MessageType, PublicKey};

#[derive(Clone, Copy)]
enum Tier {
    Small,
    Medium,
    Large,
}

impl Tier {
    fn name(self) -> &'static str {
        match self {
            Self::Small => "Small",
            Self::Medium => "Medium",
            Self::Large => "Large",
        }
    }
}

fn key32(tag: u8, n: usize) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[1] = (n / 256) as u8;
    b[2] = (n % 256) as u8;
    b
}

fn pk_of(tag: u8, n: usize) -> PublicKey {
    PublicKey(key32(tag, n))
}

fn home_pk() -> PublicKey {
    pk_of(0x01, 0)
}

fn acct_g() -> GraphId {
    GraphId::account(&home_pk())
}

fn friend_g(i: usize) -> GraphId {
    GraphId::friend(&home_pk(), &pk_of(0x10, i))
}

fn dev_pk(i: usize) -> PublicKey {
    pk_of(0x30, i)
}

fn build_home(n_acct: usize, n_chats: usize, n_msgs: usize) -> EventStore {
    let mut store = EventStore::default();
    let hp = home_pk();
    let ag = acct_g();
    for i in 0..n_acct {
        let content = match i % 4 {
            0 => Content::Fact {
                subject: Subject::Account,
                value: Value::Name(format!("User {i}")),
            },
            1 => Content::Fact {
                subject: Subject::Friend(pk_of(0x10, i % n_chats.max(1))),
                value: Value::Name(format!("Friend {i}")),
            },
            2 => Content::ReadUpTo {
                graph: friend_g(i % n_chats.max(1)),
                event: EventId(key32(0x40, i)),
                rank: i as u64,
            },
            _ => Content::Fact {
                subject: Subject::Account,
                value: Value::StatusMessage(format!("Status {i}")),
            },
        };
        store.create(ag, hp, (i + 1) as i64, content);
    }
    for c in 0..n_chats {
        let g = friend_g(c);
        let fp = pk_of(0x10, c);
        for m in 0..n_msgs {
            let author = if m % 2 == 0 { hp } else { fp };
            let msg = format!("chat-{c}-msg-{m}-payload").into_bytes();
            let content = if m % 2 == 0 {
                Content::Send {
                    sender: "Me".to_owned(),
                    message: msg,
                    kind: MessageType::Normal,
                }
            } else {
                Content::Received {
                    from: None,
                    sender: "Friend".to_owned(),
                    message: msg,
                    kind: MessageType::Normal,
                }
            };
            store.create(g, author, (1000 + c * 10000 + m) as i64, content);
        }
    }
    store
}

struct Metrics {
    wire_bytes: usize,
    max_msg: usize,
    rounds: usize,
    events_sent: usize,
}

fn converse(
    home: &mut EventStore,
    replica: &mut Replica,
    rep_store: &mut EventStore,
    start: Vec<SessionMessage>,
) -> Metrics {
    let mut to_replica = start;
    let mut m = Metrics {
        wire_bytes: 0,
        max_msg: 0,
        rounds: 0,
        events_sent: 0,
    };
    let record = |msg: &SessionMessage, m: &mut Metrics| {
        let len = msg.encode().len();
        m.wire_bytes += len;
        if len > m.max_msg {
            m.max_msg = len;
        }
        if let SessionMessage::Events(es) = msg {
            m.events_sent += es.len();
        }
    };
    for _ in 0..2000 {
        if to_replica.is_empty() {
            break;
        }
        m.rounds += 1;
        let mut next = Vec::new();
        for msg in to_replica {
            record(&msg, &mut m);
            let replies = replica.received(rep_store, msg);
            for r in replies {
                record(&r, &mut m);
                match r {
                    SessionMessage::Events(es) => {
                        for b in es {
                            let _ = home.insert(&b);
                        }
                    }
                    other => next.extend(session::answer(home, &other)),
                }
            }
        }
        to_replica = next;
    }
    m
}

fn hello() -> SessionMessage {
    SessionMessage::Hello {
        version: 1,
        features: Features::ACCOUNT_SYNC,
    }
}

fn run_fresh_pair(tier: Tier) -> (Metrics, &'static str) {
    let (na, nc, nm) = match tier {
        Tier::Small => (10, 5, 20),
        Tier::Medium => (200, 40, 80),
        Tier::Large => (1000, 100, 100),
    };
    let mut home = build_home(na, nc, nm);
    let mut rep_store = EventStore::default();
    let mut rep = Replica::new(dev_pk(1), &home_pk());
    let start = vec![hello(), session::summary(&home)];
    let m = converse(&mut home, &mut rep, &mut rep_store, start);
    let ok = rep.caught_up()
        && AccountState::of(&home, &acct_g()) == AccountState::of(&rep_store, &acct_g());
    (m, if ok { "OK" } else { "FAIL" })
}

fn run_reconnect_delta(tier: Tier) -> (Metrics, &'static str) {
    let (nc, nm, delta) = match tier {
        Tier::Small => (10, 30, 5),
        Tier::Medium => (50, 80, 20),
        Tier::Large => (200, 100, 50),
    };
    let mut home = build_home(20, nc, nm);
    let mut rep_store = EventStore::default();
    let mut rep = Replica::new(dev_pk(1), &home_pk());
    let start = vec![hello(), session::summary(&home)];
    let _ = converse(&mut home, &mut rep, &mut rep_store, start);
    rep.offline();
    for i in 0..delta {
        home.create(
            friend_g(0),
            pk_of(0x10, 0),
            (900_000 + i) as i64,
            Content::Received {
                from: None,
                sender: "Friend".to_owned(),
                message: format!("new-{i}").into_bytes(),
                kind: MessageType::Normal,
            },
        );
    }
    let start2 = vec![hello(), session::summary(&home)];
    let m = converse(&mut home, &mut rep, &mut rep_store, start2);
    let ok = rep.caught_up() && m.events_sent <= delta + 5;
    (m, if ok { "OK" } else { "FAIL" })
}

fn run_diamond_dag(tier: Tier) -> (Metrics, &'static str) {
    let depth = match tier {
        Tier::Small => 30,
        Tier::Medium => 150,
        Tier::Large => 500,
    };
    let g = friend_g(0);
    let hp = home_pk();
    let dp = dev_pk(1);
    let mut home = EventStore::default();
    let (mut prev, _) = home.create(
        g,
        hp,
        1,
        Content::Send {
            sender: "Me".to_owned(),
            message: b"root".to_vec(),
            kind: MessageType::Normal,
        },
    );
    let root = prev;
    for i in 0..depth {
        let t = (2 + i * 3) as i64;
        let pr = home.get(&prev).map_or(0, |e| e.rank);
        let l_ev = Event {
            graph: g,
            author: hp,
            parents: vec![prev],
            rank: pr + 1,
            time: t,
            content: Content::Send {
                sender: "Me".to_owned(),
                message: format!("L{i}").into_bytes(),
                kind: MessageType::Normal,
            },
        };
        let l_id = home.insert(&l_ev.encode()).expect("L");
        let r_ev = Event {
            graph: g,
            author: dp,
            parents: vec![prev],
            rank: pr + 1,
            time: t + 1,
            content: Content::Send {
                sender: "Dev1".to_owned(),
                message: format!("R{i}").into_bytes(),
                kind: MessageType::Normal,
            },
        };
        let r_id = home.insert(&r_ev.encode()).expect("R");
        let m_ev = Event {
            graph: g,
            author: hp,
            parents: vec![l_id, r_id],
            rank: pr + 2,
            time: t + 2,
            content: Content::Send {
                sender: "Me".to_owned(),
                message: format!("M{i}").into_bytes(),
                kind: MessageType::Normal,
            },
        };
        let m_id = home.insert(&m_ev.encode()).expect("M");
        prev = m_id;
    }
    let expected = 1 + 3 * depth;
    let walked = home.ancestors(&[prev], expected + 10);
    let reaches_root = home.reaches(&[prev], &root);
    let ordered_len = home.graph(&g).len();
    let mut rep_store = EventStore::default();
    let mut rep = Replica::new(dp, &hp);
    let start = vec![hello(), session::summary(&home)];
    let m = converse(&mut home, &mut rep, &mut rep_store, start);
    let ok = rep.caught_up()
        && walked.len() == expected - 1
        && reaches_root
        && ordered_len == expected;
    (m, if ok { "OK" } else { "FAIL" })
}

fn run_cold_fold(tier: Tier) -> (Metrics, &'static str) {
    let (na, nc, nm) = match tier {
        Tier::Small => (200, 10, 80),
        Tier::Medium => (2000, 20, 400),
        Tier::Large => (10000, 40, 1000),
    };
    let src = build_home(na, nc, nm);
    let mut raw: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<EventId> = HashSet::new();
    for (g, _) in src.heads() {
        for (id, _) in src.graph(g) {
            if seen.insert(id)
                && let Some(b) = src.bytes(&id)
            {
                raw.push(b.to_vec());
            }
        }
    }
    let total_bytes: usize = raw.iter().map(Vec::len).sum();
    let mut reloaded = EventStore::default();
    for b in &raw {
        let _ = reloaded.insert(b);
    }
    let acct = AccountState::of(&reloaded, &acct_g());
    let mut chat_orders = 0usize;
    for c in 0..nc {
        chat_orders += reloaded.graph(&friend_g(c)).len();
    }
    let ok = acct == AccountState::of(&src, &acct_g()) && chat_orders == nc * nm;
    let m = Metrics {
        wire_bytes: total_bytes,
        max_msg: 0,
        rounds: 1,
        events_sent: raw.len(),
    };
    (m, if ok { "OK" } else { "FAIL" })
}

fn main() {
    println!("| scenario | tier | wire_bytes | max_msg | rounds | events | time_ms | status |");
    println!("| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |");
    let scenarios: &[(&str, fn(Tier) -> (Metrics, &'static str))] = &[
        ("fresh-pair", run_fresh_pair),
        ("reconnect-delta", run_reconnect_delta),
        ("diamond-dag", run_diamond_dag),
        ("cold-fold", run_cold_fold),
    ];
    for &(name, f) in scenarios {
        for tier in [Tier::Small, Tier::Medium, Tier::Large] {
            let t0 = Instant::now();
            let (m, status) = f(tier);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "| {name} | {} | {} | {} | {} | {} | {:.1} | {status} |",
                tier.name(),
                m.wire_bytes,
                m.max_msg,
                m.rounds,
                m.events_sent,
                ms
            );
        }
    }
}
