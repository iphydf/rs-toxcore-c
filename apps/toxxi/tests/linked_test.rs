use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use tox_client::model::{FriendInfo, MessageContent, MessageStatus, WindowId};
use tox_client::msg::{Cmd, IOAction, ToxAction, ToxEvent};
use tox_client::sync::account::DeviceInfo;
use tox_client::sync::devices::{self, Online};
use tox_client::sync::event::{BlobId, Content, HeldAccount};
use tox_client::sync::protocol::SessionMessage;
use toxcore::tox::{Connection, GroupNumber};
use toxcore::types::{GroupChatId, MessageType, PublicKey};
use toxxi::model::Windows;
use toxxi::msg::Msg;
use toxxi::update::{handle_command, update};
use toxxi_testing::network::{Network, model};

const HOME: PublicKey = PublicKey([1u8; 32]);
const DEVICE: PublicKey = PublicKey([2u8; 32]);
const LAPTOP: PublicKey = PublicKey([3u8; 32]);
const GROUP: GroupChatId = GroupChatId([9u8; 32]);
const CLUB: WindowId = WindowId::Group(GROUP);

/// Builds a network with a home in a group plus a second toxxi instance.
/// The second instance joined the group on a separate account before linking.
fn was_in_the_homes_group() -> (Network, usize, usize) {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("Device", DEVICE));
    let joined = |peer: PublicKey| Content::PeerJoined {
        peer,
        name: "Peer".to_owned(),
    };
    let m = &mut net.peers[home].model;
    m.session.group_numbers.insert(GroupNumber(0), GROUP);
    m.ensure_group_window(GROUP);
    m.add_notice(CLUB, joined(PublicKey([5u8; 32])));
    // Both group members share the same history graph.
    let m = &mut net.peers[device].model;
    m.ensure_group_window(GROUP);
    m.add_notice(CLUB, joined(PublicKey([6u8; 32])));
    net.tick();
    (net, home, device)
}

fn link(net: &mut Network, home: usize, device: usize) {
    net.enter(home, "/device pair");
    let link = net.peers[home].model.ui.qr.take().expect("no pairing link");
    net.enter(device, &format!("/link {link}"));
    net.tick();
}

#[test]
fn a_linked_toxxi_writes_in_a_group_it_was_in_before() {
    let (mut net, home, device) = was_in_the_homes_group();
    link(&mut net, home, device);
    assert!(
        net.peers[device]
            .model
            .domain
            .conversations
            .contains_key(&CLUB)
    );

    let index = net.peers[device]
        .model
        .ui
        .window_ids
        .iter()
        .position(|id| *id == CLUB)
        .unwrap();
    net.peers[device].model.set_active_window(index);
    net.enter(device, "after linking");
    net.tick();

    let text = MessageContent::Text("after linking".to_owned());
    assert!(
        net.peers[home].model.domain.conversations[&CLUB]
            .messages
            .iter()
            .any(|m| m.content == text),
        "the home didn't take the device's message"
    );
    assert!(net.peers[home].done.iter().any(|cmd| matches!(
        cmd,
        Cmd::Tox(ToxAction::SendGroupMessage(GROUP, MessageType::Normal, bytes, _))
            if bytes == b"after linking"
    )));
}

#[test]
fn a_toxxi_in_a_group_isnt_linked() {
    let (mut net, home, device) = was_in_the_homes_group();
    net.peers[device]
        .model
        .session
        .group_numbers
        .insert(GroupNumber(0), GROUP);
    link(&mut net, home, device);
    assert_eq!(net.peers[device].model.config.home, None);
}

/// Verifies that a linked toxxi defaults to the host name and allows renaming.
#[test]
fn a_linked_toxxi_is_called_after_its_machine_or_as_the_user_says() {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("", DEVICE));
    net.peers[device].model.host_name = "laptop".to_owned();
    link(&mut net, home, device);
    let device_name = |net: &Network| net.peers[home].model.account.devices.get(&DEVICE).cloned();
    assert_eq!(device_name(&net).as_deref(), Some("laptop (toxxi)"));

    // A device linked by an older version had no name. It names itself when
    // it starts.
    let started = toxxi::msg::Msg::Tox(tox_client::msg::ToxEvent::Started);
    net.send(
        home,
        toxxi::msg::Msg::Tox(tox_client::msg::ToxEvent::FriendName(DEVICE, String::new())),
    );
    net.tick();
    assert_eq!(device_name(&net).as_deref(), Some(""));
    net.send(device, started.clone());
    net.tick();
    assert_eq!(device_name(&net).as_deref(), Some("laptop (toxxi)"));

    // Rename the device, restart it, then clear the name.
    net.enter(device, "/device name Desk");
    assert_eq!(device_name(&net).as_deref(), Some("Desk"));
    net.send(device, started);
    net.tick();
    assert_eq!(device_name(&net).as_deref(), Some("Desk"));
    net.enter(device, "/device name");
    assert_eq!(device_name(&net).as_deref(), Some("laptop (toxxi)"));

    // Only a linked profile is a device.
    net.enter(home, "/device name Server");
    assert_eq!(net.peers[home].name, "Home");
}

/// Checks that a linked toxxi is called "toxxi", and that the home names each
/// device as it names itself, whenever that changes.
#[test]
fn the_home_names_devices_as_they_name_themselves() {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("", DEVICE));
    link(&mut net, home, device);
    let device_name = |net: &Network| net.peers[home].model.account.devices.get(&DEVICE).cloned();
    assert_eq!(device_name(&net).as_deref(), Some("toxxi"));

    net.send(
        home,
        toxxi::msg::Msg::Tox(tox_client::msg::ToxEvent::FriendName(
            DEVICE,
            "Phone".to_owned(),
        )),
    );
    net.tick();
    assert_eq!(device_name(&net).as_deref(), Some("Phone"));
}

/// Check that a linked toxxi starts with only the latest chat page.
/// Scrolling to the top should fetch older pages.
#[test]
fn scrolling_up_on_a_linked_toxxi_brings_older_messages() {
    const BOB: PublicKey = PublicKey([3u8; 32]);
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("Device", DEVICE));
    net.peers[home].model.domain.friends.insert(
        BOB,
        FriendInfo {
            name: "Bob".to_owned(),
            public_key: Some(BOB),
            status_message: String::new(),
            connection: Connection::Udp,
            is_typing: false,
            last_online: None,
        },
    );
    for n in 0..120 {
        let text = format!("{n}").into_bytes();
        net.send(
            home,
            Msg::Tox(ToxEvent::Message(BOB, MessageType::Normal, text)),
        );
    }
    net.tick();
    link(&mut net, home, device);

    let chat = WindowId::Friend(BOB);
    let shown = |net: &Network| {
        net.peers[device].model.domain.conversations[&chat]
            .messages
            .iter()
            .filter(|m| {
                m.content
                    .as_text()
                    .is_some_and(|t| t.parse::<u32>().is_ok())
            })
            .count()
    };
    let first = shown(&net);
    assert!(first < 120, "the device has it all already");

    let m = &mut net.peers[device].model;
    let index = m.ui.window_ids.iter().position(|id| *id == chat).unwrap();
    m.set_active_window(index);
    // Pretend the last render had 50 lines, 10 of them on screen.
    let state = m.ui.window_state.entry(chat).or_default();
    state.last_height = 10;
    state.msg_list_state.total_height = 50;
    net.send(
        device,
        Msg::Input(Event::Key(KeyEvent::new(
            KeyCode::PageUp,
            KeyModifiers::SHIFT,
        ))),
    );
    assert_eq!(shown(&net), first + 50);
}

#[test]
fn a_linked_toxxi_shows_why_the_home_refused_its_event() {
    let (mut net, home, device) = was_in_the_homes_group();
    link(&mut net, home, device);
    // toxxi homes refuse files for groups: they don't share them yet.
    let file = Content::File {
        sender: "Device".to_owned(),
        file_id: None,
        name: "cat.png".to_owned(),
        size: 3,
        incoming: false,
        blob: Some(BlobId([7u8; 32])),
    };
    net.act(device, |m| m.add_notice(CLUB, file));

    let messages = &net.peers[device].model.domain.conversations[&CLUB].messages;
    assert!(
        messages
            .iter()
            .any(|m| matches!(m.content, MessageContent::FileTransfer { .. })
                && m.status == MessageStatus::Failed),
        "no failed file in {messages:#?}"
    );
    let reason = MessageContent::Text("toxxi can't send files to groups yet".to_owned());
    assert!(
        messages.iter().any(|m| m.content == reason),
        "no reason in {messages:#?}"
    );
}

/// Check that every device of the account knows what each device is. A device
/// can only describe itself.
#[test]
fn every_device_says_what_it_is() {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("", DEVICE));
    for (peer, host, os) in [
        (home, "server", "Debian GNU/Linux 13"),
        (device, "laptop", "NixOS 26.05"),
    ] {
        net.peers[peer].model.host_name = host.to_owned();
        net.peers[peer].model.os = os.to_owned();
    }
    link(&mut net, home, device);
    net.tick();
    // The server runs the account. The laptop links to it.
    let info = |host: &str, os: &str| DeviceInfo {
        app: "toxxi".to_owned(),
        host: host.to_owned(),
        os: os.to_owned(),
        accounts: vec![HeldAccount {
            account: HOME,
            name: "Home".to_owned(),
            home: host == "server",
        }],
    };
    for peer in [home, device] {
        let infos = &net.peers[peer].model.account.device_infos;
        assert_eq!(
            infos.get(&HOME),
            Some(&info("server", "Debian GNU/Linux 13"))
        );
        assert_eq!(infos.get(&DEVICE), Some(&info("laptop", "NixOS 26.05")));
    }
    let shown: Vec<_> = devices::list(&net.peers[device].model)
        .iter()
        .map(|d| (d.what(), d.home, d.this, d.online))
        .collect();
    assert_eq!(
        shown,
        vec![
            (
                "toxxi on server, Debian GNU/Linux 13".to_owned(),
                true,
                false,
                Online::Now
            ),
            (
                "toxxi on laptop, NixOS 26.05".to_owned(),
                false,
                true,
                Online::Now
            ),
        ]
    );

    net.act(device, |m| {
        m.record_in_account(vec![Content::DeviceInfo {
            device: HOME,
            app: "other".to_owned(),
            host: String::new(),
            os: String::new(),
            accounts: Vec::new(),
        }])
    });
    net.tick();
    assert_eq!(
        net.peers[home].model.account.device_infos.get(&HOME),
        Some(&info("server", "Debian GNU/Linux 13"))
    );
}

/// Checks that the home notes when a device went offline, and that the other
/// devices see it.
#[test]
fn the_devices_see_when_another_was_last_online() {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let phone = net.add(model("", DEVICE));
    let laptop = net.add(model("", LAPTOP));
    link(&mut net, home, phone);
    link(&mut net, home, laptop);
    net.tick();
    let online = |net: &Network| {
        devices::list(&net.peers[phone].model)
            .into_iter()
            .find(|device| device.key == LAPTOP)
            .map(|device| device.online)
    };
    assert_eq!(online(&net), Some(Online::Now));

    net.disconnect(home, laptop);
    net.tick();
    let last = net.peers[home].model.domain.friends[&LAPTOP].last_online;
    assert!(last.is_some(), "the home didn't note when the laptop left");
    assert_eq!(online(&net), last.map(Online::Last));
}

/// Checks that `/device map` shows which app holds which account, and where
/// the home of each account runs.
#[test]
fn the_map_shows_which_app_holds_which_account() {
    const TABLET: PublicKey = PublicKey([4u8; 32]);
    const KITCHEN: PublicKey = PublicKey([5u8; 32]);
    const WORK: PublicKey = PublicKey([6u8; 32]);
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let phone = net.add(model("", DEVICE));
    for (peer, host, os) in [
        (home, "server", "Debian GNU/Linux 13"),
        (phone, "Pixel 9", "Android 16"),
    ] {
        net.peers[peer].model.host_name = host.to_owned();
        net.peers[peer].model.os = os.to_owned();
    }
    link(&mut net, home, phone);
    net.tick();
    let held = |account, name: &str, home| HeldAccount {
        account,
        name: name.to_owned(),
        home,
    };
    // Two more apps: one is the home of the account Work, the other links to it.
    net.peers[home]
        .model
        .config
        .sync_devices
        .extend([TABLET, KITCHEN]);
    let mut described = |pk, app: &str, host: &str, os: &str, accounts| {
        net.act(home, |m| {
            m.record_in_account(vec![
                Content::Device {
                    pk,
                    name: host.to_owned(),
                },
                Content::DeviceInfo {
                    device: pk,
                    app: app.to_owned(),
                    host: host.to_owned(),
                    os: os.to_owned(),
                    accounts,
                },
            ])
        });
    };
    described(
        TABLET,
        "JS Tox",
        "tablet",
        "Android 14",
        vec![held(HOME, "Home", false), held(WORK, "Work", true)],
    );
    described(
        KITCHEN,
        "kTox",
        "kitchen",
        "Android 15",
        vec![held(HOME, "Home", false), held(WORK, "Work", false)],
    );
    net.tick();

    handle_command(&mut net.peers[phone].model, "/device map");
    assert_eq!(
        net.peers[phone]
            .model
            .domain
            .console_messages
            .back()
            .map(|m| &m.content),
        Some(&MessageContent::List(vec![
            "--- Accounts ---".to_owned(),
            "Pixel 9".to_owned(),
            "  toxxi, Android 16: Home → toxxi on server".to_owned(),
            "kitchen".to_owned(),
            "  kTox, Android 15: Home → toxxi on server, Work → JS Tox on tablet".to_owned(),
            "server".to_owned(),
            "  toxxi, Debian GNU/Linux 13: Home (home)".to_owned(),
            "tablet".to_owned(),
            "  JS Tox, Android 14: Home → toxxi on server, Work (home)".to_owned(),
        ]))
    );
}

/// Checks that the home hears that we hold an event only once it's on disk.
#[test]
fn a_linked_toxxi_confirms_events_after_writing_them() {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let device = net.add(model("Device", DEVICE));
    link(&mut net, home, device);

    let request = Content::FriendRequest {
        pk: LAPTOP,
        message: "hi".to_owned(),
    };
    let cmds = net.peers[home].model.record_in_account(vec![request]);
    let [Cmd::IO(IOAction::AppendEvents(records, pushes))] = cmds.as_slice() else {
        panic!("{cmds:?}");
    };
    let event = Msg::Tox(ToxEvent::SyncMessage(HOME, pushes[0].1.clone()));
    let cmds = update(&mut net.peers[device].model, event);

    let [Cmd::IO(IOAction::AppendEvents(written, replies))] = cmds.as_slice() else {
        panic!("the replies don't wait for the write: {cmds:?}");
    };
    assert_eq!(written, records);
    assert!(replies.iter().any(|(to, reply)| {
        *to == HOME
            && matches!(
                SessionMessage::decode(reply),
                Ok(Some(SessionMessage::Heads { .. }))
            )
    }));
}
