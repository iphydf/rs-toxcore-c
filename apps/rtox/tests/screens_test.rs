use rtox::app::load;
use rtox::screens::{Input, Model, Screen, Toggle, handle_input};
use tempfile::TempDir;
use tox_client::config::Config;
use tox_client::model::{FriendInfo, PendingItem, ToxSelfInfo, WindowId};
use tox_client::msg::{AppCmd, Cmd, IOAction, IOEvent, ToxAction, ToxEvent};
use tox_client::view::View;
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{
    Address, ConferenceId, FileId, FileKind, GroupChatId, MessageType, PublicKey,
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
    handle_input(&mut model, Input::Show(Screen::AddFriend));
    model.ui.friend_id.lock().unwrap().insert("not an id");

    assert!(handle_input(&mut model, Input::AddFriend).is_empty());

    assert!(model.ui.notice.is_some());
    assert_eq!(model.ui.screen, Screen::AddFriend);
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
fn create_group_uses_the_name_or_a_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    model.ui.group_name.lock().unwrap().insert("Friends");

    let named = handle_input(&mut model, Input::CreateGroup);
    let unnamed = handle_input(&mut model, Input::CreateGroup);

    assert_eq!(
        named,
        vec![Cmd::Tox(ToxAction::CreateGroup("Friends".to_owned()))]
    );
    assert_eq!(
        unnamed,
        vec![Cmd::Tox(ToxAction::CreateGroup("Group".to_owned()))]
    );
}

#[test]
fn join_group_takes_a_chat_id_and_an_optional_password() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir, Config::default());
    handle_input(&mut model, Input::Show(Screen::NewChat));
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
