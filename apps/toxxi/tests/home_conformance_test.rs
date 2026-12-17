use serde_json::Value as J;
use tempfile::TempDir;
use tox_client::config::Config;
use tox_client::model::{
    ConferenceReconcileInfo, FriendInfo, GroupReconcileInfo, ToxSelfInfo, WindowId,
};
use tox_client::msg::{Cmd, IOAction, SendFailure, SystemEvent, ToxAction, ToxEvent};
use tox_client::sync::event::{Content, Event, EventId, GraphId};
use tox_client::sync::protocol::{Features, SessionMessage};
use tox_client::sync::store::{EVENTS_FILE, append_log};
use tox_client::utils::{decode_hex, parse_hex};
use toxcore::tox::{
    Address, ConferenceNumber, Connection, FriendMessageId, GroupNumber, UserStatus,
};
use toxcore::types::{ConferenceId, GroupChatId, PublicKey};
use toxxi::model::{Model, load_or_initialize, save_state};
use toxxi::msg::Msg;
use toxxi::update::{handle_command, update};

/// toxxi shares no files in groups yet.
const GROUP_FILES: bool = false;

fn key(j: &J) -> [u8; 32] {
    parse_hex(j.as_str().unwrap()).unwrap()
}

fn keys(j: &J) -> impl Iterator<Item = [u8; 32]> + '_ {
    j.as_array().unwrap().iter().map(key)
}

fn friend(pk: PublicKey) -> FriendInfo {
    FriendInfo {
        name: "Friend".to_owned(),
        public_key: Some(pk),
        status_message: String::new(),
        connection: Connection::Udp,
        is_typing: false,
        last_online: None,
    }
}

/// A home in the chats of the file, with the device in session. `dir` is the
/// config directory of this toxxi.
struct Home {
    m: Model,
    device: PublicKey,
    dir: TempDir,
}

impl Home {
    fn new(file: &J) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut home = Self {
            m: start(file, &dir, Config::default(), Config::default()),
            device: PublicKey(key(&file["keys"]["device"])),
            dir,
        };
        // Keep windows open for groups missing from Tox.
        for id in keys(&file["home"]["gone"]) {
            home.m.ensure_group_window(GroupChatId(id));
        }
        let prefix: String = file["keys"]["device"]
            .as_str()
            .unwrap()
            .chars()
            .take(8)
            .collect();
        let cmds = handle_command(&mut home.m, &format!("/device allow {prefix}"));
        home.written(&cmds);
        home.hello();
        home
    }

    /// Restarts toxxi from the saved state.
    fn restart(&mut self, file: &J) {
        save_state(self.dir.path(), &self.m).unwrap();
        let (saved, runtime) = (self.m.saved_config.clone(), self.m.config.clone());
        self.m = start(file, &self.dir, saved, runtime);
        self.hello();
    }

    fn hello(&mut self) {
        let hello = SessionMessage::hello(Features::ACCOUNT_SYNC).encode();
        self.settled(Msg::Tox(ToxEvent::SyncMessage(self.device, hello)));
    }

    /// Handles `msg`, then the tick that records the account changes.
    fn settled(&mut self, msg: Msg) -> Vec<Cmd> {
        let mut cmds = update(&mut self.m, msg);
        cmds.extend(update(&mut self.m, Msg::System(SystemEvent::Tick)));
        self.written(&cmds);
        cmds
    }

    /// Writes the events of `cmds` to the log.
    fn written(&self, cmds: &[Cmd]) {
        for cmd in cmds {
            if let Cmd::IO(IOAction::AppendEvents(records, _)) = cmd {
                append_log(&self.dir.path().join(EVENTS_FILE), records).unwrap();
            }
        }
    }
}

/// Starts toxxi from `dir`, with a Tox in the chats of the file.
fn start(file: &J, dir: &TempDir, saved: Config, runtime: Config) -> Model {
    let me = PublicKey(key(&file["keys"]["me"]));
    let device = PublicKey(key(&file["keys"]["device"]));
    let self_info = ToxSelfInfo {
        tox_id: Address::from_public_key(me, 0),
        name: "Me".to_owned(),
        status_msg: String::new(),
        status_type: UserStatus::None,
    };
    let friends = std::iter::once(device)
        .chain(keys(&file["home"]["friends"]).map(PublicKey))
        .map(friend)
        .collect();
    let groups = keys(&file["home"]["groups"])
        .chain(keys(&file["home"]["away"]))
        .enumerate()
        .map(|(n, id)| GroupReconcileInfo {
            number: GroupNumber(n as u32),
            chat_id: GroupChatId(id),
            name: None,
            role: None,
            self_name: None,
        })
        .collect();
    let conferences = keys(&file["home"]["conferences"])
        .enumerate()
        .map(|(n, id)| ConferenceReconcileInfo {
            number: ConferenceNumber(n as u32),
            id: ConferenceId(id),
            title: None,
        })
        .collect();
    load_or_initialize(
        dir.path(),
        self_info,
        friends,
        groups,
        conferences,
        saved,
        runtime,
    )
}

/// Returns sync messages in `cmds` sent to `to` (directly or after storing events).
fn sent_to(cmds: &[Cmd], to: PublicKey) -> Vec<SessionMessage> {
    cmds.iter()
        .flat_map(|cmd| match cmd {
            Cmd::Tox(ToxAction::SyncSend(pk, bytes)) => vec![(pk, bytes)],
            Cmd::IO(IOAction::AppendEvents(_, pushes)) => {
                pushes.iter().map(|(pk, bytes)| (pk, bytes)).collect()
            }
            _ => Vec::new(),
        })
        .filter(|(pk, _)| **pk == to)
        .filter_map(|(_, bytes)| SessionMessage::decode(bytes).ok().flatten())
        .collect()
}

/// Returns the Tox response to a home command. Accept messages unless the home
/// is away from or missing the group.
fn answer(m: &Model, cmd: &Cmd, away: &[GroupChatId]) -> Option<Msg> {
    let event = match cmd {
        Cmd::Tox(ToxAction::SendMessage(pk, _, _, id)) => {
            ToxEvent::MessageSent(*pk, FriendMessageId(0), *id)
        }
        Cmd::Tox(ToxAction::SendGroupMessage(chat, _, _, id)) => {
            match m.session.group_numbers.iter().find(|(_, c)| *c == chat) {
                Some((&n, _)) if !away.contains(chat) => ToxEvent::GroupMessageSent(n, *id),
                _ => ToxEvent::MessageSendFailed(WindowId::Group(*chat), *id, SendFailure::Later),
            }
        }
        Cmd::Tox(ToxAction::SendConferenceMessage(conference, _, _, id)) => {
            let (&n, _) = m
                .session
                .conference_numbers
                .iter()
                .find(|(_, c)| *c == conference)?;
            ToxEvent::ConferenceMessageSent(n, *id)
        }
        _ => return None,
    };
    Some(Msg::Tox(event))
}

/// Processes `msg` along with follow-up Tox responses. Returns collected
/// commands and whether Tox accepted a message.
fn handled(home: &mut Home, msg: Msg, away: &[GroupChatId]) -> (Vec<Cmd>, bool) {
    let (mut all, mut took) = (Vec::new(), false);
    let mut queue = vec![msg];
    while let Some(msg) = queue.pop() {
        let cmds = home.settled(msg);
        for answer in cmds.iter().filter_map(|cmd| answer(&home.m, cmd, away)) {
            took |= !matches!(answer, Msg::Tox(ToxEvent::MessageSendFailed(..)));
            queue.push(answer);
        }
        all.extend(cmds);
    }
    (all, took)
}

/// Hands the event of the case to the home, and names the outcome. A case
/// with `away` gets two outcomes: one while the home is out of the groups, and
/// one after it restarts and is back.
fn outcome(file: &J, case: &J) -> (Option<String>, String) {
    let mut home = Home::new(file);
    let device = home.device;
    let away: Vec<GroupChatId> = keys(&file["home"]["away"]).map(GroupChatId).collect();
    let bytes = decode_hex(case["events"][0]["bytes"].as_str().unwrap()).unwrap();
    let id = EventId::of(&bytes);
    let event = Event::decode(&bytes).unwrap();
    let message = SessionMessage::Events(vec![bytes]).encode();
    let given = Msg::Tox(ToxEvent::SyncMessage(device, message));
    if case.get("away").is_none() {
        let (cmds, took) = handled(&mut home, given, &[]);
        return (None, named(&home, &cmds, took, id, &event));
    }
    let (cmds, took) = handled(&mut home, given, &away);
    let waiting = match named(&home, &cmds, took, id, &event).as_str() {
        "dropped" => "waits".to_owned(),
        other => return (Some(other.to_owned()), other.to_owned()),
    };
    home.restart(file);
    // Tox joins the gone groups again.
    let (mut cmds, mut took) = (Vec::new(), false);
    let known = home.m.session.group_numbers.len();
    for (n, id) in keys(&file["home"]["gone"]).enumerate() {
        let joined = ToxEvent::GroupCreated(GroupNumber((known + n) as u32), GroupChatId(id), None);
        let (more, sent) = handled(&mut home, Msg::Tox(joined), &[]);
        cmds.extend(more);
        took |= sent;
    }
    // Back in the groups, toxxi tries again within 5 seconds.
    for _ in 0..25 {
        let (more, sent) = handled(&mut home, Msg::System(SystemEvent::Tick), &[]);
        cmds.extend(more);
        took |= sent;
    }
    (Some(waiting), named(&home, &cmds, took, id, &event))
}

/// Names the outcome of the event `id` of the device in `cmds`.
fn named(home: &Home, cmds: &[Cmd], took: bool, id: EventId, event: &Event) -> String {
    let replies = sent_to(cmds, home.device);
    let refused = replies.iter().any(|reply| match reply {
        SessionMessage::Events(events) => events.iter().any(|bytes| {
            matches!(Event::decode(bytes).map(|e| e.content),
                Ok(Content::Refused { event, .. }) if event == id)
        }),
        _ => false,
    });
    let fetches = match event.content {
        Content::File {
            blob: Some(blob), ..
        } => replies.contains(&SessionMessage::WantBlob(blob)),
        _ => false,
    };
    let account = event.graph == GraphId::account(&home.m.domain.self_public_key());
    match (refused, took, fetches) {
        (true, _, _) => "refused",
        _ if account && home.m.events.contains(&id) => "kept",
        _ if account => "dropped",
        (_, true, _) => "sends",
        (_, _, true) => "fetches",
        _ => "dropped",
    }
    .to_owned()
}

/// Picks the outcome for toxxi from a choice.
fn chosen(outcome: &J) -> &str {
    match outcome {
        J::String(outcome) => outcome,
        choice if GROUP_FILES => choice["with_group_files"].as_str().unwrap(),
        choice => choice["without"].as_str().unwrap(),
    }
}

#[test]
fn test_homes() {
    let file: J =
        serde_json::from_str(include_str!("../../../sync/conformance/home.json")).unwrap();
    let mut failures = Vec::new();
    for case in file["homes"].as_array().unwrap() {
        let expected = chosen(&case["outcome"]);
        let away = case.get("away").map(chosen);
        let (waiting, actual) = outcome(&file, case);
        if waiting.as_deref() != away || actual != expected {
            failures.push(format!(
                "{}\n  expected {away:?} {expected}\n  actual   {waiting:?} {actual}",
                case["name"].as_str().unwrap(),
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
