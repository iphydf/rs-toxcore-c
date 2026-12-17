use rtox::app::{incoming, load};
use rtox::screens::{Dialog, Input, Model, Screen, Toggle, back, handle_input};
use tempfile::TempDir;
use tox_client::config::Config;
use tox_client::model::{FriendInfo, GroupSettings, PendingItem, ToxSelfInfo, WindowId};
use tox_client::msg::{AppCmd, Cmd, IOAction, IOEvent, SystemEvent, ToxAction, ToxEvent};
use tox_client::sync::event::ChatId;
use tox_client::sync::fact::{Subject, Value};
use tox_client::sync::facts::can_set_topic;
use tox_client::view::View;
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{
    Address, ConferenceId, FileId, FileKind, GROUP_MAX_TOPIC_LENGTH, GroupChatId,
    GroupPrivacyState, GroupRole, GroupVoiceState, MessageType, PublicKey,
};

const ALICE: PublicKey = PublicKey([1; 32]);

fn model(dir: &TempDir, config: Config) -> Model {
    let me = ToxSelfInfo {
        tox_id: Address([0; 38]),
        name: "Me".to_owned(),
        status_msg: String::new(),
        status_type: UserStatus::None,
    };
    let alice = FriendInfo {
        name: "Alice".to_owned(),
        public_key: Some(ALICE),
        status_message: String::new(),
        connection: Connection::Tcp,
        is_typing: false,
        last_online: None,
    };
    load(
        dir.path(),
        me,
        vec![alice],
        vec![],
        vec![],
        config.clone(),
        config,
    )
}

fn type_draft(model: &Model, text: &str) {
    model.ui.draft.lock().unwrap().insert(text);
}

#[test]
fn a_message_in_another_chat_is_unread_until_the_chat_opens() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    model.add_friend_message(ALICE, MessageType::Normal, "hi".to_owned());
    assert_eq!(model.ui.unread_count(WindowId::Friend(ALICE)), 1);

    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );

    assert_eq!(model.ui.chat(), Some(WindowId::Friend(ALICE)));
    assert_eq!(model.ui.unread_count(WindowId::Friend(ALICE)), 0);
    handle_input(&mut model, Input::Show(Screen::Chats));
    assert_eq!(model.ui.chat(), None);
}

#[test]
fn send_sends_the_draft_to_the_chat_on_screen_and_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    type_draft(&model, "hello");

    let cmds = handle_input(&mut model, Input::Send);

    assert!(cmds.iter().any(|cmd| matches!(
        cmd,
        Cmd::Tox(ToxAction::SendMessage(pk, MessageType::Normal, text, _))
            if *pk == ALICE && text.as_slice() == b"hello"
    )));
    let conv = &model.domain.conversations[&WindowId::Friend(ALICE)];
    assert_eq!(
        conv.messages.last().and_then(|msg| msg.content.as_text()),
        Some("hello")
    );
    assert_eq!(model.ui.draft.lock().unwrap().value, "");
}

#[test]
fn a_draft_with_a_blocked_word_stays_and_isnt_sent() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        blocked_strings: vec!["secret".to_owned()],
        ..Config::default()
    };
    let mut model = model(&dir, config);
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    type_draft(&model, "my Secret");

    let cmds = handle_input(&mut model, Input::Send);

    assert!(cmds.is_empty());
    assert!(model.ui.notice.is_some());
    assert_eq!(model.ui.draft.lock().unwrap().value, "my Secret");
}

#[test]
fn an_empty_draft_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    type_draft(&model, "   ");

    assert!(handle_input(&mut model, Input::Send).is_empty());
}

#[test]
fn add_friend_sends_a_request_to_a_tox_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let bob = Address::from_public_key(PublicKey([2; 32]), 7);
    model.ui.friend_id.lock().unwrap().insert(&bob.to_string());

    let cmds = handle_input(&mut model, Input::AddFriend);

    assert_eq!(
        cmds,
        vec![Cmd::Tox(ToxAction::AddFriend(bob, "Hello".to_owned()))]
    );
    assert_eq!(model.ui.screen, Screen::Chats);
    assert_eq!(model.ui.friend_id.lock().unwrap().value, "");
}

#[test]
fn add_friend_with_a_bad_id_says_why_and_keeps_the_form() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Show(Screen::Add));
    model.ui.friend_id.lock().unwrap().insert("not an id");

    assert!(handle_input(&mut model, Input::AddFriend).is_empty());

    assert!(model.ui.notice.is_some());
    assert_eq!(model.ui.screen, Screen::Add);
    assert_eq!(model.ui.friend_id.lock().unwrap().value, "not an id");
}

#[test]
fn a_friend_request_can_be_accepted_or_declined() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let bob = PublicKey([2; 32]);
    let carol = PublicKey([3; 32]);
    for pk in [bob, carol] {
        model.add_pending(PendingItem::FriendRequest {
            pk,
            message: "hi".to_owned(),
        });
    }

    let accepted = handle_input(&mut model, Input::Accept(0));
    let declined = handle_input(&mut model, Input::Decline(1));

    assert_eq!(accepted, vec![Cmd::Tox(ToxAction::AcceptFriend(bob))]);
    assert!(declined.is_empty());
    // A friend request stays until Tox adds the friend.
    assert_eq!(model.domain.pending_items.len(), 1);
}

#[test]
fn a_new_friend_is_listed_and_opens_before_anyone_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let bob = PublicKey([2; 32]);
    model.domain.friends.insert(
        bob,
        FriendInfo {
            name: "Bob".to_owned(),
            public_key: Some(bob),
            status_message: String::new(),
            connection: Connection::None,
            is_typing: false,
            last_online: None,
        },
    );

    let listed: Vec<_> = rtox::ui::chats(&model)
        .iter()
        .map(|item| item.window)
        .collect();
    assert!(listed.contains(&WindowId::Friend(bob)));

    handle_input(&mut model, Input::Show(Screen::Chat(WindowId::Friend(bob))));
    assert!(
        model
            .domain
            .conversations
            .contains_key(&WindowId::Friend(bob))
    );
    assert_eq!(model.ui.chat(), Some(WindowId::Friend(bob)));
}

#[test]
fn create_group_needs_a_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    model.ui.group_name.lock().unwrap().insert("Friends");

    let named = handle_input(&mut model, Input::CreateGroup);
    let unnamed = handle_input(&mut model, Input::CreateGroup);

    assert_eq!(
        named,
        vec![Cmd::Tox(ToxAction::CreateGroup("Friends".to_owned()))]
    );
    assert!(unnamed.is_empty());
}

#[test]
fn join_group_takes_a_chat_id_and_an_optional_password() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Show(Screen::Add));
    model.ui.chat_id.lock().unwrap().insert("xyz");
    assert!(handle_input(&mut model, Input::JoinGroup).is_empty());
    assert!(model.ui.notice.is_some());

    model.ui.chat_id.lock().unwrap().select_all();
    model.ui.chat_id.lock().unwrap().insert(&"ab".repeat(32));
    model.ui.password.lock().unwrap().insert("secret");

    assert_eq!(
        handle_input(&mut model, Input::JoinGroup),
        vec![Cmd::Tox(ToxAction::JoinGroup(
            GroupChatId([0xab; 32]),
            Some("secret".to_owned())
        ))]
    );
}

#[test]
fn the_info_screen_invites_friends_and_leaves_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = GroupChatId([5; 32]);
    model.ensure_group_window(chat);
    handle_input(&mut model, Input::Show(Screen::Info(WindowId::Group(chat))));

    assert_eq!(
        handle_input(&mut model, Input::Invite(ALICE)),
        vec![Cmd::Tox(ToxAction::InviteFriendToGroup(chat, ALICE))]
    );
    let left = handle_input(&mut model, Input::Leave);

    assert!(left.contains(&Cmd::Tox(ToxAction::LeaveGroup(chat))));
    assert!(
        !model
            .domain
            .conversations
            .contains_key(&WindowId::Group(chat))
    );
    assert_eq!(model.ui.screen, Screen::Chats);
}

#[test]
fn send_file_sends_a_readable_file_to_the_friend_on_screen() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let path = dir.path().join("photo.jpg");
    std::fs::write(&path, [0; 1234]).unwrap();
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );

    let cmds = handle_input(&mut model, Input::SendFile(path.clone()));
    let missing = handle_input(&mut model, Input::SendFile(dir.path().join("gone")));

    assert!(matches!(
        cmds.as_slice(),
        [Cmd::Tox(ToxAction::FileSend { friend, size: 1234, name, .. })]
            if *friend == ALICE && name == "photo.jpg"
    ));
    assert!(missing.is_empty());
    assert!(model.ui.notice.is_some());
}

#[test]
fn an_offered_file_can_be_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let file = FileId([9; 32]);
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::Tox(ToxEvent::FileRecv(
            ALICE,
            file,
            FileKind::DATA,
            100,
            "notes.txt".to_owned(),
        )),
        handle_input,
    );

    let cmds = handle_input(&mut model, Input::AcceptFile(ALICE, file));

    assert!(cmds.iter().any(|cmd| matches!(
        cmd,
        Cmd::IO(IOAction::OpenFileForReceiving(pk, id, name, 100))
            if *pk == ALICE && *id == file && name == "notes.txt"
    )));
}

#[test]
fn the_profile_screen_shows_and_saves_the_name_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Show(Screen::Profile));
    assert_eq!(model.ui.name.lock().unwrap().value, "Me");

    model.ui.name.lock().unwrap().select_all();
    model.ui.name.lock().unwrap().insert("Pip");
    model.ui.status.lock().unwrap().insert("On the bus");
    let cmds = handle_input(&mut model, Input::SaveProfile);

    assert_eq!(
        cmds,
        vec![
            Cmd::Tox(ToxAction::SetName("Pip".to_owned())),
            Cmd::Tox(ToxAction::SetStatusMessage("On the bus".to_owned())),
        ]
    );
    assert_eq!(model.domain.self_name, "Pip");
    // Saving again changes nothing.
    assert!(handle_input(&mut model, Input::SaveProfile).is_empty());
}

#[test]
fn a_network_toggle_saves_the_setting_and_reloads_tox() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let udp = model.config.udp_enabled;

    let cmds = handle_input(&mut model, Input::Toggle(Toggle::Udp));

    assert_eq!(model.config.udp_enabled, !udp);
    assert_eq!(model.saved_config.udp_enabled, !udp);
    assert!(cmds.contains(&Cmd::IO(IOAction::SaveConfig(model.saved_config.clone()))));
    assert!(cmds.contains(&Cmd::App(AppCmd::ReloadTox)));
}

#[test]
fn a_profile_with_friends_cant_be_linked_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    model.ui.link.lock().unwrap().insert("tox:anything");

    assert!(handle_input(&mut model, Input::Link).is_empty());
    assert!(
        model
            .ui
            .notice
            .as_deref()
            .is_some_and(|notice| notice.starts_with("Can't link"))
    );
}

#[test]
fn pair_shows_a_link_for_a_new_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());

    handle_input(&mut model, Input::Pair);

    assert!(model.ui.pair_link.is_some());
}

#[test]
fn the_model_can_move_to_another_thread() {
    fn send<T: Send>() {}
    send::<Model>();
}

#[test]
fn a_chat_key_names_the_same_chat_again() {
    for window in [
        WindowId::Friend(ALICE),
        WindowId::Group(GroupChatId([5; 32])),
        WindowId::Conference(ConferenceId([6; 32])),
    ] {
        let key = rtox::screens::chat_key(window).unwrap();
        assert_eq!(rtox::screens::parse_chat_key(&key), Some(window));
    }
    assert_eq!(rtox::screens::chat_key(WindowId::Console), None);
    assert_eq!(rtox::screens::parse_chat_key("friend:xyz"), None);
}

#[test]
fn incoming_lists_the_new_messages_from_others() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    model.add_friend_message(ALICE, MessageType::Normal, "old".to_owned());
    let next = model.domain.next_internal_id;
    model.add_friend_message(ALICE, MessageType::Normal, "new".to_owned());
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    model.ui.draft.lock().unwrap().insert("mine");
    handle_input(&mut model, Input::Send);

    assert_eq!(
        rtox::app::incoming(&model, next),
        vec![(
            WindowId::Friend(ALICE),
            "Alice".to_owned(),
            "new".to_owned()
        )]
    );
}

#[test]
fn a_large_picture_shrinks_into_an_avatar_for_tox() {
    let dir = tempfile::tempdir().unwrap();
    let photo = dir.path().join("photo.png");
    let noise = image::RgbImage::from_fn(1200, 900, |x, y| {
        image::Rgb([
            (x * 7 % 256) as u8,
            (y * 13 % 256) as u8,
            ((x ^ y) % 256) as u8,
        ])
    });
    noise.save(&photo).unwrap();
    let out = dir.path().join("avatar.png");

    let avatar = rtox::avatar::shrink(&photo, &out).unwrap();

    assert!(std::fs::metadata(&avatar).unwrap().len() <= tox_client::sync::avatars::MAX_SIZE);
    let shrunk = image::open(&avatar).unwrap();
    assert_eq!(shrunk.width(), shrunk.height());
}

#[test]
fn set_avatar_keeps_the_picture_and_makes_it_the_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let picture = dir.path().join("avatar.png");
    image::RgbImage::new(8, 8).save(&picture).unwrap();

    let cmds = handle_input(&mut model, Input::SetAvatar(picture.clone()));
    assert_eq!(cmds, vec![Cmd::IO(IOAction::KeepAvatar(picture.clone()))]);

    let blobs = dir.path().join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    let blob = tox_client::sync::event::BlobId::of(std::fs::File::open(&picture).unwrap()).unwrap();
    std::fs::copy(&picture, blobs.join(tox_client::utils::encode_hex(&blob.0))).unwrap();
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::IO(IOEvent::AvatarKept(Ok(blob))),
        handle_input,
    );

    assert!(tox_client::sync::avatars::own_avatar(&model).is_some());
}

#[test]
fn a_call_is_answered_muted_and_hung_up_on_the_screens() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    tox_client::update::update(
        &mut model,
        tox_client::msg::Msg::Tox(ToxEvent::CallRinging {
            friend: ALICE,
            video: false,
        }),
        handle_input,
    );

    // The call rings by itself. It's no message to report.
    assert!(rtox::app::incoming(&model, tox_client::model::InternalMessageId(0)).is_empty());

    let cmds = handle_input(
        &mut model,
        Input::Call {
            friend: ALICE,
            video: false,
        },
    );
    assert!(cmds.contains(&Cmd::Tox(ToxAction::CallTake {
        friend: ALICE,
        video: false,
    })));
    let cmds = handle_input(&mut model, Input::Film(true));
    assert!(cmds.contains(&Cmd::Tox(ToxAction::CallCamera(true))));
    let cmds = handle_input(&mut model, Input::Mute(true));
    assert!(cmds.contains(&Cmd::Tox(ToxAction::CallMute(true))));
    let cmds = handle_input(&mut model, Input::HangUp(ALICE));
    assert!(cmds.contains(&Cmd::Tox(ToxAction::CallHangUp(ALICE))));
    assert!(model.session.call.is_none());
}

#[test]
fn back_from_every_screen_leads_to_the_chat_list() {
    let chat = WindowId::Friend(ALICE);
    let screens = [
        Screen::Chats,
        Screen::Chat(chat),
        Screen::Add,
        Screen::Profile,
        Screen::Info(chat),
        Screen::Settings,
    ];
    for screen in screens {
        let mut back = screen;
        for _ in screens {
            back = match back.parent() {
                Some(parent) => parent,
                None => break,
            };
        }
        assert_eq!(back, Screen::Chats, "back from {screen:?}");
    }
    assert_eq!(Screen::Info(chat).parent(), Some(Screen::Chat(chat)));
    assert_eq!(Screen::Chats.parent(), None);
}

#[test]
fn back_closes_the_menu_before_it_leaves_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Show(Screen::Settings));
    handle_input(&mut model, Input::Menu(true));
    assert_eq!(back(&model), Some(Input::Menu(false)));

    handle_input(&mut model, Input::Menu(false));
    assert_eq!(back(&model), Some(Input::Show(Screen::Chats)));
    handle_input(&mut model, Input::Show(Screen::Chats));
    assert_eq!(back(&model), None);
}

#[test]
fn a_screen_from_the_menu_closes_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Menu(true));
    handle_input(&mut model, Input::Show(Screen::Profile));
    assert!(!model.ui.menu);
    assert_eq!(model.ui.screen, Screen::Profile);
}

/// Returns the typing notifications in `cmds`.
fn typing(cmds: &[Cmd]) -> Vec<(PublicKey, bool)> {
    cmds.iter()
        .filter_map(|cmd| match cmd {
            Cmd::Tox(ToxAction::SetTyping(friend, typing)) => Some((*friend, *typing)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_friend_sees_us_type_until_we_send_or_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = WindowId::Friend(ALICE);
    handle_input(&mut model, Input::Show(Screen::Chat(chat)));

    type_draft(&model, "h");
    assert_eq!(
        typing(&handle_input(&mut model, Input::Typed)),
        [(ALICE, true)]
    );
    type_draft(&model, "i");
    assert_eq!(typing(&handle_input(&mut model, Input::Typed)), []);

    let sent = handle_input(&mut model, Input::Send);
    assert_eq!(typing(&sent), [(ALICE, false)]);

    // An empty draft isn't typing.
    type_draft(&model, "x");
    handle_input(&mut model, Input::Typed);
    model.ui.draft.lock().unwrap().select_all();
    model.ui.draft.lock().unwrap().delete_selection();
    assert_eq!(
        typing(&handle_input(&mut model, Input::Typed)),
        [(ALICE, false)]
    );
}

#[test]
fn leaving_the_chat_stops_typing() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    type_draft(&model, "hello");
    handle_input(&mut model, Input::Typed);
    handle_input(&mut model, Input::Show(Screen::Chats));

    let cmds = tox_client::update::update(
        &mut model,
        rtox::app::Msg::System(SystemEvent::Tick),
        handle_input,
    );
    assert_eq!(typing(&cmds), [(ALICE, false)]);
}

/// Returns the internal ID of the newest message from Alice.
fn alice_said(model: &mut Model, text: &str) -> tox_client::model::InternalMessageId {
    model
        .add_friend_message(ALICE, MessageType::Normal, text.to_owned())
        .unwrap()
        .internal_id
}

/// Returns the text that `cmds` send to Alice.
fn sent_text(cmds: &[Cmd]) -> Option<String> {
    cmds.iter().find_map(|cmd| match cmd {
        Cmd::Tox(ToxAction::SendMessage(friend, _, text, _)) if *friend == ALICE => {
            Some(String::from_utf8_lossy(text).into_owned())
        }
        _ => None,
    })
}

#[test]
fn a_reply_quotes_the_message_it_answers() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = WindowId::Friend(ALICE);
    let question = alice_said(&mut model, "Coming?\n> earlier quote");
    handle_input(&mut model, Input::Show(Screen::Chat(chat)));
    handle_input(&mut model, Input::MessageMenu(Some(question)));
    handle_input(&mut model, Input::Reply(question));
    assert_eq!(model.ui.message_menu, None);
    assert_eq!(model.ui.reply.as_ref().unwrap().text, "Coming?");

    type_draft(&model, "Yes");
    let cmds = handle_input(&mut model, Input::Send);
    assert_eq!(sent_text(&cmds).as_deref(), Some("> Coming?\nYes"));
    assert_eq!(model.ui.reply, None);
}

#[test]
fn a_reply_stays_with_its_chat() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = WindowId::Friend(ALICE);
    let question = alice_said(&mut model, "Coming?");
    handle_input(&mut model, Input::Show(Screen::Chat(chat)));
    handle_input(&mut model, Input::Reply(question));
    handle_input(&mut model, Input::Show(Screen::Info(chat)));
    handle_input(&mut model, Input::Show(Screen::Chat(chat)));
    assert!(model.ui.reply.is_some());
    handle_input(&mut model, Input::Show(Screen::Chats));
    assert_eq!(model.ui.reply, None);
}

#[test]
fn back_closes_a_dialog_and_a_message_menu_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = WindowId::Friend(ALICE);
    let question = alice_said(&mut model, "Coming?");
    handle_input(&mut model, Input::Show(Screen::Chat(chat)));
    handle_input(&mut model, Input::MessageMenu(Some(question)));
    assert_eq!(back(&model), Some(Input::MessageMenu(None)));
    handle_input(&mut model, Input::MessageMenu(None));
    handle_input(&mut model, Input::Ask(Dialog::RemoveFriend(ALICE)));
    assert_eq!(back(&model), Some(Input::Dismiss));
    handle_input(&mut model, Input::Dismiss);
    assert_eq!(back(&model), Some(Input::Show(Screen::Chats)));
}

#[test]
fn removing_a_friend_deletes_them_and_their_chat() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = WindowId::Friend(ALICE);
    alice_said(&mut model, "Bye");
    handle_input(&mut model, Input::Show(Screen::Info(chat)));
    handle_input(&mut model, Input::Ask(Dialog::RemoveFriend(ALICE)));

    let cmds = handle_input(&mut model, Input::RemoveFriend(ALICE));

    assert!(cmds.contains(&Cmd::Tox(ToxAction::DeleteFriend(ALICE))));
    assert!(!model.domain.friends.contains_key(&ALICE));
    assert!(!model.domain.conversations.contains_key(&chat));
    assert_eq!(model.ui.dialog, None);
    assert_eq!(model.ui.screen, Screen::Chats);
}

#[test]
fn a_tap_on_a_message_opens_no_menu() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let question = alice_said(&mut model, "Coming?");
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    handle_input(&mut model, Input::Press(question));
    handle_input(&mut model, Input::Release(question));
    assert_eq!(model.ui.message_menu, None);
    assert_eq!(model.ui.press, None);
}

const HOUR: u64 = 60 * 60 * 1000;

/// Returns the notifications for a new message from Alice.
fn notified_by_alice(model: &mut Model) -> usize {
    let next = model.domain.next_internal_id;
    model.add_friend_message(ALICE, MessageType::Normal, "hi".to_owned());
    incoming(model, next).len()
}

#[test]
fn a_muted_chat_doesnt_notify() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let alice = WindowId::Friend(ALICE);
    assert_eq!(notified_by_alice(&mut model), 1);

    handle_input(&mut model, Input::MuteFor(alice, Some(HOUR)));
    assert_eq!(notified_by_alice(&mut model), 0);

    handle_input(&mut model, Input::Unmute(alice));
    assert_eq!(notified_by_alice(&mut model), 1);

    handle_input(&mut model, Input::MuteFor(alice, None));
    assert_eq!(notified_by_alice(&mut model), 0);
}

#[test]
fn a_mute_ends_after_its_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());

    handle_input(&mut model, Input::MuteFor(WindowId::Friend(ALICE), Some(0)));

    assert_eq!(notified_by_alice(&mut model), 1);
}

#[test]
fn a_muted_group_can_still_notify_of_mentions() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    let chat = GroupChatId([5; 32]);
    let group = WindowId::Group(chat);
    let notified = |model: &mut Model, text: &str| {
        let next = model.domain.next_internal_id;
        model.add_group_message(
            chat,
            MessageType::Normal,
            "Bob".to_owned(),
            text.to_owned(),
            None,
        );
        incoming(model, next).len()
    };
    // Mentions still notify unless the user turns that off.
    handle_input(&mut model, Input::MuteFor(group, Some(HOUR)));
    assert_eq!(notified(&mut model, "hello all"), 0);
    assert_eq!(notified(&mut model, "hi Me"), 1);

    handle_input(&mut model, Input::MuteMentions(group, false));
    assert_eq!(notified(&mut model, "hi Me"), 0);
}

fn save_nickname(model: &mut Model, nickname: &str) -> Vec<Cmd> {
    handle_input(model, Input::Show(Screen::Info(WindowId::Friend(ALICE))));
    let mut field = model.ui.nickname.lock().unwrap();
    field.select_all();
    field.insert(nickname);
    drop(field);
    handle_input(model, Input::SaveNickname(ALICE))
}

#[test]
fn a_nickname_shows_instead_of_the_friends_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());

    let cmds = save_nickname(&mut model, " Al ");

    assert!(cmds.iter().any(|cmd| matches!(
        cmd,
        Cmd::IO(IOAction::SaveConfig(config)) if config.nicknames[&ALICE] == "Al"
    )));
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::Tox(ToxEvent::FriendName(ALICE, "Alice 2".to_owned())),
        handle_input,
    );
    let next = model.domain.next_internal_id;
    model.add_friend_message(ALICE, MessageType::Normal, "hi".to_owned());
    assert_eq!(incoming(&model, next)[0].1, "Al");
    assert_eq!(model.window_name(WindowId::Friend(ALICE)), "Al");

    save_nickname(&mut model, "");
    assert_eq!(model.window_name(WindowId::Friend(ALICE)), "Alice 2");
}

#[test]
fn the_history_has_the_friends_own_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    save_nickname(&mut model, "Al");

    let msg = model
        .add_friend_message(ALICE, MessageType::Normal, "hi".to_owned())
        .unwrap();

    assert_eq!(msg.sender, "Alice");
}

#[test]
fn removing_a_friend_removes_the_nickname() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    save_nickname(&mut model, "Al");

    handle_input(&mut model, Input::RemoveFriend(ALICE));

    assert!(model.saved_config.nicknames.is_empty());
}

const GROUP: GroupChatId = GroupChatId([5; 32]);

fn join_group(model: &mut Model, role: GroupRole) {
    let window = WindowId::Group(GROUP);
    model.ensure_group_window(GROUP);
    let conv = model.domain.conversations.get_mut(&window).unwrap();
    conv.self_role = Some(role);
    conv.topic = Some("Old".to_owned());
}

fn lock_topic(model: &mut Model, topic_lock: bool) {
    let settings = GroupSettings {
        privacy: GroupPrivacyState::Private,
        peer_limit: 100,
        password: String::new(),
        topic_lock,
        voice_state: GroupVoiceState::All,
        self_pk: PublicKey([6; 32]),
    };
    model.session.group_settings.insert(GROUP, settings);
}

fn set_topic(model: &mut Model, topic: &str) -> Vec<Cmd> {
    handle_input(model, Input::Show(Screen::Info(WindowId::Group(GROUP))));
    let mut field = model.ui.topic.lock().unwrap();
    assert_eq!(field.value, "Old");
    field.select_all();
    field.insert(topic);
    drop(field);
    handle_input(model, Input::SetTopic(GROUP))
}

#[test]
fn the_info_page_sets_the_topic() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    join_group(&mut model, GroupRole::Founder);

    let cmds = set_topic(&mut model, "New");

    assert!(matches!(
        &cmds[..],
        [Cmd::Tox(ToxAction::SetGroupTopic(GROUP, topic))] if topic == "New"
    ));
}

#[test]
fn a_topic_over_the_limit_is_not_set() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    join_group(&mut model, GroupRole::Founder);

    let cmds = set_topic(&mut model, &"x".repeat(GROUP_MAX_TOPIC_LENGTH + 1));

    assert!(cmds.is_empty());
    assert_eq!(model.ui.notice.as_deref(), Some("The topic is too long."));
}

#[test]
fn only_moderators_set_a_locked_topic() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    for (role, locked, allowed) in [
        (GroupRole::Founder, true, true),
        (GroupRole::Moderator, true, true),
        (GroupRole::User, true, false),
        (GroupRole::User, false, true),
        (GroupRole::Observer, false, false),
    ] {
        join_group(&mut model, role);
        lock_topic(&mut model, locked);
        assert_eq!(can_set_topic(&model, GROUP), allowed, "{role:?} {locked}");
    }
}

#[test]
fn a_linked_device_knows_the_topic_lock_from_the_home() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    join_group(&mut model, GroupRole::User);
    assert!(!can_set_topic(&model, GROUP));

    let subject = Subject::Chat(ChatId::Group(GROUP));
    model.account.facts.set(subject, Value::TopicLock(false));

    assert!(can_set_topic(&model, GROUP));
}
