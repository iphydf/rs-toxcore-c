use blinc_layout::renderer::RenderTree;
use blinc_theme::{ColorScheme, ThemeState};
use rtox::app::load;
use rtox::screens::{Input, Model, Screen, handle_input};
use rtox::ui::{Actions, Area, screen};
use rtox::video::Pictures;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tox_client::config::Config;
use tox_client::model::{FriendInfo, ToxSelfInfo, WindowId};
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{Address, MessageType, PublicKey};

const ALICE: PublicKey = PublicKey([1; 32]);

/// The tests take turns. Blinc contexts are global.
static LOCK: Mutex<()> = Mutex::new(());

fn model(dir: &TempDir) -> Model {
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
        Config::default(),
        Config::default(),
    )
}

/// Returns the names that a screen reader reads on the screen of `model`.
fn read(model: &Model) -> Vec<String> {
    let _turn = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if ThemeState::try_get().is_none() {
        ThemeState::init(rtox::theme::bundle(), ColorScheme::Dark);
        blinc_layout::text_measurer::init_text_measurer();
    }
    let tell: Actions = Arc::new(|_| {});
    let (width, height) = (420.0, 800.0);
    let mut tree = RenderTree::from_element(&screen(
        model,
        &tell,
        Area::window(width, height),
        &Pictures::default(),
    ));
    tree.compute_layout(width, height);
    tree.accessibility_nodes()
        .into_iter()
        .map(|node| format!("{:?} {}", node.role, node.label))
        .collect()
}

#[test]
fn a_screen_reader_reads_the_messages() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir);
    model.add_friend_message(ALICE, MessageType::Normal, "Are you there?".to_owned());
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );
    let nodes = read(&model);
    assert!(
        nodes
            .iter()
            .any(|node| node.starts_with("Text Alice: Are you there?")),
        "{nodes:?}"
    );
}

#[test]
fn a_screen_reader_reads_the_names_of_the_settings() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir);
    handle_input(&mut model, Input::Show(Screen::Settings));
    let nodes = read(&model);
    for name in ["UDP", "IPv6", "Local discovery"] {
        assert!(nodes.contains(&format!("Switch {name}")), "{nodes:?}");
    }
}

#[test]
fn a_screen_reader_reads_only_the_open_menu() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir);
    handle_input(&mut model, Input::Menu(true));
    let nodes = read(&model);
    assert!(nodes.contains(&"Button Settings".to_owned()), "{nodes:?}");
    assert!(!nodes.contains(&"Button Menu".to_owned()), "{nodes:?}");
}

/// Returns the scroll state of the page on screen.
fn page_scroll(model: &Model) -> blinc_layout::widgets::scroll::SharedScrollPhysics {
    let shown = model.ui.page_scroll.lock().unwrap();
    shown.as_ref().unwrap().1.clone()
}

#[test]
fn a_page_keeps_its_scroll_position_until_another_page_opens() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model(&dir);
    handle_input(&mut model, Input::Show(Screen::Profile));
    read(&model);
    let profile = page_scroll(&model);
    read(&model);
    assert!(Arc::ptr_eq(&profile, &page_scroll(&model)));

    handle_input(&mut model, Input::Show(Screen::Settings));
    read(&model);
    assert!(!Arc::ptr_eq(&profile, &page_scroll(&model)));
}
