use blinc_app::{BlincApp, BlincConfig};
use blinc_theme::{BlincTheme, ColorScheme, ThemeState};
use rtox::app::load;
use rtox::screens::{Input, Model, Screen, handle_input};
use rtox::ui::{Actions, Area, screen};
use rtox::video::{Pictures, rgba, rotate};
use std::path::PathBuf;
use std::sync::Arc;
use tox_client::call_bridge::Frame;
use tox_client::config::Config;
use tox_client::model::{FriendInfo, PendingItem, ToxSelfInfo, WindowId};
use tox_client::msg::ToxEvent;
use tox_client::sync::event::Content;
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{Address, FileId, FileKind, GroupChatId, MessageType, PublicKey};
use toxcore::types::{AvHeight, AvWidth};

const WIDTH: u32 = 420;
const HEIGHT: u32 = 800;

fn friend(name: &str, key: u8) -> FriendInfo {
    FriendInfo {
        name: name.to_owned(),
        public_key: Some(PublicKey([key; 32])),
        status_message: String::new(),
        connection: Connection::Tcp,
        is_typing: false,
        last_online: None,
    }
}

/// Renders `model` and writes it to `name` in `RTOX_SHOTS`, or the temporary
/// directory. Returns the pixels.
fn render(app: &mut BlincApp, model: &Model, name: &str) -> Vec<u8> {
    render_call(app, model, &Pictures::default(), name)
}

/// Renders `model` with the pictures of a video call.
fn render_call(app: &mut BlincApp, model: &Model, pictures: &Pictures, name: &str) -> Vec<u8> {
    let tell: Actions = Arc::new(|_| {});
    let pixels = app
        .render_to_rgba8(
            &screen(
                model,
                &tell,
                Area::window(WIDTH as f32, HEIGHT as f32),
                pictures,
            ),
            WIDTH,
            HEIGHT,
        )
        .unwrap();
    let dir = std::env::var_os("RTOX_SHOTS").map_or_else(std::env::temp_dir, PathBuf::from);
    let image: image::RgbaImage =
        image::ImageBuffer::from_raw(WIDTH, HEIGHT, pixels.clone()).unwrap();
    image.save(dir.join(name)).unwrap();
    pixels
}

fn draws_something(pixels: &[u8]) -> bool {
    pixels.chunks(4).any(|pixel| pixel != &pixels[..4])
}

#[test]
#[ignore = "needs a Vulkan device: run with --ignored in apps/rtox/shell.nix"]
fn the_chat_list_and_a_chat_render() {
    ThemeState::init(BlincTheme::bundle(), ColorScheme::Dark);
    blinc_layout::text_measurer::init_text_measurer();
    let mut app = BlincApp::with_config(BlincConfig {
        sample_count: 1,
        ..Default::default()
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let me = ToxSelfInfo {
        tox_id: Address([0; 38]),
        name: "Me".to_owned(),
        status_msg: String::new(),
        status_type: UserStatus::None,
    };
    let friends = vec![friend("Alice", 1), friend("Bob", 2)];
    let mut model = load(
        dir.path(),
        me,
        friends,
        vec![],
        vec![],
        Config::default(),
        Config::default(),
    );
    let alice = PublicKey([1; 32]);
    model.add_friend_message(alice, MessageType::Normal, "Are you there?".to_owned());
    model.add_friend_message(alice, MessageType::Normal, "It works!".to_owned());

    assert!(draws_something(&render(&mut app, &model, "rtox-chats.png")));

    tox_client::update::update(
        &mut model,
        rtox::app::Msg::Tox(ToxEvent::FileRecv(
            alice,
            FileId([9; 32]),
            FileKind::DATA,
            2_400_000,
            "holiday.jpg".to_owned(),
        )),
        handle_input,
    );
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(alice))),
    );
    model.ui.draft.lock().unwrap().insert("Yes, here");
    handle_input(&mut model, Input::Send);
    assert!(draws_something(&render(&mut app, &model, "rtox-chat.png")));

    let chat = GroupChatId([5; 32]);
    model.ensure_group_window(chat);
    if let Some(conv) = model.domain.conversations.get_mut(&WindowId::Group(chat)) {
        conv.name = "Tox talk".to_owned();
        conv.topic = Some("All about Tox".to_owned());
    }
    let picture = dir.path().join("me.png");
    image::RgbImage::from_fn(64, 64, |x, y| {
        image::Rgb([(x * 4) as u8, (y * 4) as u8, 200])
    })
    .save(&picture)
    .unwrap();
    let blobs = dir.path().join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    let blob = tox_client::sync::event::BlobId::of(std::fs::File::open(&picture).unwrap()).unwrap();
    std::fs::copy(&picture, blobs.join(tox_client::utils::encode_hex(&blob.0))).unwrap();
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::IO(tox_client::msg::IOEvent::AvatarKept(Ok(blob))),
        handle_input,
    );
    model.add_pending(PendingItem::FriendRequest {
        pk: PublicKey([3; 32]),
        message: "Hi, it's Carol".to_owned(),
    });
    for (screen, name) in [
        (Screen::Chats, "rtox-chats-pending.png"),
        (Screen::Requests, "rtox-requests.png"),
        (Screen::AddFriend, "rtox-add.png"),
        (Screen::Profile, "rtox-profile.png"),
        (Screen::NewChat, "rtox-new.png"),
        (Screen::Settings, "rtox-settings.png"),
        (Screen::Devices, "rtox-devices.png"),
        (Screen::Info(WindowId::Group(chat)), "rtox-info.png"),
    ] {
        if screen == Screen::Devices {
            handle_input(&mut model, Input::Pair);
            // This computer is the home. A phone went offline.
            let phone = PublicKey([4; 32]);
            model.app = "rTox";
            model.host_name = "desk".to_owned();
            model.os = "Debian GNU/Linux 13".to_owned();
            let mut info = FriendInfo::new(phone, Connection::None);
            info.last_online = Some(1_766_000_000_000);
            model.domain.friends.insert(phone, info);
            model.config.sync_devices.push(phone);
            model.record_in_account(vec![
                Content::Device {
                    pk: phone,
                    name: "Pixel 9 (bTox)".to_owned(),
                },
                Content::DeviceInfo {
                    device: phone,
                    app: "bTox".to_owned(),
                    host: "Pixel 9".to_owned(),
                    os: "Android 16".to_owned(),
                    accounts: Vec::new(),
                },
            ]);
            model.record_account();
        }
        handle_input(&mut model, Input::Show(screen));
        if screen == Screen::Profile {
            // Render twice. Blinc loads pictures in the background.
            render(&mut app, &model, name);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        assert!(draws_something(&render(&mut app, &model, name)));
    }

    let friend = *model.domain.friends.keys().next().unwrap();
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::Tox(tox_client::msg::ToxEvent::CallRinging {
            friend,
            video: false,
        }),
        handle_input,
    );
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(friend))),
    );
    assert!(draws_something(&render(
        &mut app,
        &model,
        "rtox-ringing.png"
    )));
    handle_input(
        &mut model,
        Input::Call {
            friend,
            video: false,
        },
    );
    tox_client::update::update(
        &mut model,
        rtox::app::Msg::Tox(tox_client::msg::ToxEvent::CallConnected(friend)),
        handle_input,
    );
    assert!(draws_something(&render(&mut app, &model, "rtox-call.png")));

    // A frame with stripes of grey from black to white.
    let (width, height) = (320, 240);
    let frame = Frame {
        width: AvWidth(width),
        height: AvHeight(height),
        y: (0..usize::from(width) * usize::from(height))
            .map(|n| (16 + n % usize::from(width) * 219 / usize::from(width)) as u8)
            .collect(),
        u: vec![128; usize::from(width) * usize::from(height) / 4],
        v: vec![200; usize::from(width) * usize::from(height) / 4],
    };
    let pictures = Pictures::default();
    pictures.set_friend(Some(rgba(&frame, false)));
    pictures.set_own(Some(rgba(&rotate(frame, 1), true)));
    assert!(draws_something(&render_call(
        &mut app,
        &model,
        &pictures,
        "rtox-video.png"
    )));
}
