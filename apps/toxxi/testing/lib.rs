#![forbid(unsafe_code)]

pub mod network;
pub mod snapshot;
pub mod tester;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
pub use snapshot::{buffer_to_string, configure_insta};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use tox_client::config::Config;
use tox_client::model::{DomainState, FriendInfo, SessionState, ToxSelfInfo};
use tox_client::msg::{Cmd, IOAction};
use tox_client::time::RealTimeProvider;
use toxcore::tox::Address;
use toxcore::tox::Connection;
use toxcore::tox::UserStatus;
use toxcore::types::PublicKey;
use toxxi::app::AppContext;
use toxxi::model::{Model, UiState, load_or_initialize};
use toxxi::msg::Msg;
use toxxi::update::update;

pub fn create_test_model() -> Model {
    let config = Config::default();
    let domain = DomainState::new(
        Address([0u8; 38]),
        "Tester".to_string(),
        "I am a test".to_string(),
        UserStatus::None,
    );
    Model::new(domain, config.clone(), config, UiState::new())
}

pub fn add_test_friend(model: &mut Model, pk: PublicKey) {
    model.domain.friends.insert(
        pk,
        FriendInfo {
            name: format!("Friend {}", pk.0[0]),
            public_key: Some(pk),
            status_message: "".to_string(),
            connection: Connection::Tcp,
            is_typing: false,
            last_online: None,
        },
    );
    model.ensure_friend_window(pk);
}

pub fn send_key(model: &mut Model, code: KeyCode, modifiers: KeyModifiers) -> Vec<Cmd> {
    update(
        model,
        Msg::Input(Event::Key(KeyEvent::new(code, modifiers))),
    )
}

pub fn start(config_dir: &Path, friends: &[PublicKey]) -> Model {
    let self_info = ToxSelfInfo {
        tox_id: Address([0u8; 38]),
        name: "Me".to_owned(),
        status_msg: String::new(),
        status_type: UserStatus::None,
    };
    let friends = friends
        .iter()
        .enumerate()
        .map(|(i, &pk)| FriendInfo {
            name: format!("Friend {}", i),
            public_key: Some(pk),
            status_message: String::new(),
            connection: Connection::None,
            is_typing: false,
            last_online: None,
        })
        .collect();
    load_or_initialize(
        config_dir,
        self_info,
        friends,
        vec![],
        vec![],
        Config::default(),
        Config::default(),
    )
}

pub fn app_context(rt: &Runtime, dir: &Path) -> (AppContext, mpsc::Receiver<IOAction>) {
    let (tx_tox_action, _) = mpsc::channel();
    let (tx_io, rx_io) = mpsc::channel();
    let ctx = AppContext {
        runtime: tox_client::runtime::Runtime::new(tx_tox_action, tx_io, rt.spawn(async {})),
        savedata_path: None,
        config_dir: dir.to_path_buf(),
        screenshots_dir: dir.join("screenshots"),
    };
    (ctx, rx_io)
}

pub struct TestContext {
    pub temp_dir: TempDir,
    pub config_dir: PathBuf,
}

impl Default for TestContext {
    fn default() -> Self {
        Self::new()
    }
}

impl TestContext {
    pub fn new() -> Self {
        let temp_dir = TempDir::new().unwrap();
        let config_dir = temp_dir.path().to_path_buf();
        Self {
            temp_dir,
            config_dir,
        }
    }

    pub fn create_model(&self) -> Model {
        let config = Config::default();
        let domain = DomainState {
            tox_id: Address([1u8; 38]),
            self_name: "Tester".to_string(),
            self_status_message: "".to_string(),
            self_status_type: UserStatus::None,
            self_connection_status: Connection::None,
            friends: HashMap::new(),
            conversations: HashMap::new(),
            console_messages: std::collections::VecDeque::new(),
            tox_logs: HashMap::new(),
            pending_items: Vec::new(),
            next_internal_id: tox_client::model::InternalMessageId(1),
            file_transfers: HashMap::new(),
        };

        Model {
            domain,
            ui: UiState::new(),
            session: SessionState::default(),
            saved_config: config.clone(),
            config,
            tick_count: 0,
            time_provider: Arc::new(RealTimeProvider::new(None)),
            disk: Arc::new(tox_client::disk::RealDisk),
            host_name: String::new(),
            app: "toxxi",
            os: String::new(),
            events: Default::default(),
            message_events: HashMap::new(),
            account: Default::default(),
            blobs: Default::default(),
        }
    }
}
