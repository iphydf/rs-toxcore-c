use blinc_layout::LayoutNodeId;
use blinc_layout::event_router::{EventRouter, MouseButton};
use blinc_layout::renderer::RenderTree;
use blinc_theme::{ColorScheme, ThemeState};
use rtox::app::load;
use rtox::screens::{Input, Screen, handle_input};
use rtox::ui::{Actions, Area, screen};
use rtox::video::Pictures;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tox_client::config::Config;
use tox_client::model::{FriendInfo, ToxSelfInfo, WindowId};
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{Address, MessageType, PublicKey};

const ALICE: PublicKey = PublicKey([1; 32]);

fn deliver(tree: &mut RenderTree, events: Vec<(LayoutNodeId, u32)>, x: f32, y: f32) {
    for (node, event) in events {
        tree.dispatch_event(node, event, x, y);
    }
}

#[test]
fn a_long_press_on_a_message_opens_its_menu() {
    ThemeState::init(rtox::theme::bundle(), ColorScheme::Dark);
    blinc_layout::text_measurer::init_text_measurer();
    let dir = tempfile::tempdir().unwrap();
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
    let mut model = load(
        dir.path(),
        me,
        vec![alice],
        vec![],
        vec![],
        Config::default(),
        Config::default(),
    );
    let message = model
        .add_friend_message(ALICE, MessageType::Normal, "Are you there?".to_owned())
        .unwrap()
        .internal_id;
    handle_input(
        &mut model,
        Input::Show(Screen::Chat(WindowId::Friend(ALICE))),
    );

    let told: Arc<Mutex<Vec<Input>>> = Arc::default();
    let tell: Actions = {
        let told = told.clone();
        Arc::new(move |input| told.lock().unwrap().push(input))
    };
    let (width, height) = (420.0, 800.0);
    let build = |model: &rtox::screens::Model| {
        let mut tree = RenderTree::from_element(&screen(
            model,
            &tell,
            Area::window(width, height),
            &Pictures::default(),
        ));
        tree.compute_layout(width, height);
        tree
    };
    // Handle the inputs from the screen. rTox does this in its update loop.
    let update = |model: &mut rtox::screens::Model| {
        let inputs: Vec<Input> = told.lock().unwrap().drain(..).collect();
        for input in inputs {
            handle_input(model, input);
        }
    };
    let mut tree = build(&model);
    let bubble = tree
        .accessibility_nodes()
        .into_iter()
        .find(|node| node.label.starts_with("Alice: Are you there?"))
        .unwrap();
    let (x, y) = (
        bubble.bounds.x + bubble.bounds.width / 2.0,
        bubble.bounds.y + bubble.bounds.height / 2.0,
    );

    let mut router = EventRouter::new();
    let events = router.on_mouse_down(&tree, x, y, MouseButton::Left);
    deliver(&mut tree, events, x, y);
    update(&mut model);
    // Something else changes while the finger is down. The screen is built
    // again.
    tree = build(&model);
    std::thread::sleep(Duration::from_millis(600));
    let events = router.on_mouse_up(&tree, x, y, MouseButton::Left);
    deliver(&mut tree, events, x, y);
    update(&mut model);

    assert_eq!(model.ui.message_menu, Some(message));
}
