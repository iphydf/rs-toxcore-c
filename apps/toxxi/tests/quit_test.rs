use ratatui::{Terminal, backend::TestBackend};
use std::sync::mpsc;
use tox_client::model::PendingItem;
use tox_client::msg::{SystemEvent, ToxEvent};
use tox_client::runtime;
use toxcore::types::PublicKey;
use toxxi::app::{Dirs, run};
use toxxi::model::load_state;
use toxxi::msg::Msg;

#[tokio::test(flavor = "multi_thread")]
async fn test_quit_saves_what_arrived_right_after_it() {
    let dir = tempfile::tempdir().unwrap();
    let dirs = Dirs {
        client: runtime::Dirs {
            savedata: None,
            config: dir.path().to_path_buf(),
            downloads: dir.path().join("downloads"),
            device: String::new(),
            app: "toxxi",
            os: String::new(),
        },
        screenshots: dir.path().join("screenshots"),
    };
    let pk = PublicKey([1; 32]);
    let message = "hello".to_owned();
    let (tx, rx) = mpsc::channel();
    tx.send(Msg::System(SystemEvent::Quit)).unwrap();
    tx.send(Msg::Tox(ToxEvent::FriendRequest(pk, message.clone())))
        .unwrap();

    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    run(&mut terminal, dirs, |_| {}, (tx, rx)).await.unwrap();

    let state = load_state(dir.path()).unwrap().unwrap();
    assert_eq!(
        state.domain.pending_items,
        [PendingItem::FriendRequest { pk, message }]
    );
}
