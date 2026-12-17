//! Runs the Tox and IO workers of a client and carries out its commands.

use crate::call_bridge::Media;
use crate::config::{self, Config};
use crate::model::{ConferenceReconcileInfo, FriendInfo, GroupReconcileInfo, Model, ToxSelfInfo};
use crate::msg::{AppCmd, Cmd, IOAction, Msg, SystemEvent, ToxAction};
use crate::utils::Tell;
use crate::view::View;
use crate::{bootstrap, io, worker};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use tokio::task::JoinHandle;

pub const TICK_RATE: Duration = Duration::from_millis(200);

/// Directories for the files of a client.
pub struct Dirs {
    /// Profile file. None runs with a new profile that isn't saved.
    pub savedata: Option<PathBuf>,
    /// Directory for config, state, and event logs.
    pub config: PathBuf,
    /// Directory for received files if the settings don't name one.
    pub downloads: PathBuf,
    /// Machine name shown to other linked devices, or empty if unavailable.
    pub device: String,
    /// The name of the app. The other devices show it after the machine name.
    pub app: &'static str,
    /// Name of the operating system, shown on the other devices.
    pub os: String,
}

/// Returns the name of this operating system, like "Debian GNU/Linux 13", or
/// Rust's name for it ("linux") if the system doesn't say.
pub fn os_name() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|release| {
            release.lines().find_map(|line| {
                line.strip_prefix("PRETTY_NAME=")
                    .map(|name| name.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| std::env::consts::OS.to_owned())
}

/// The workers of a running client.
pub struct Runtime {
    tx_tox: mpsc::Sender<ToxAction>,
    tx_io: mpsc::Sender<IOAction>,
    tox: JoinHandle<()>,
    ticks: Option<JoinHandle<()>>,
}

/// Starts the workers of the profile in `dirs`. With `media`, we take calls
/// ourselves. `adjust` changes the config for this run only, and `load` makes
/// the model from the account. The workers send messages to `tx`.
pub async fn start<V: View, I: Send + 'static>(
    dirs: Dirs,
    media: Media,
    adjust: impl FnOnce(&mut Config),
    load: impl FnOnce(
        &Path,
        ToxSelfInfo,
        Vec<FriendInfo>,
        Vec<GroupReconcileInfo>,
        Vec<ConferenceReconcileInfo>,
        Config,
        Config,
    ) -> Model<V>,
    tx: mpsc::Sender<Msg<I>>,
) -> Result<(Model<V>, Runtime), Box<dyn Error>> {
    let saved_config = config::load_config(&dirs.config);
    let mut runtime_config = saved_config.clone();
    adjust(&mut runtime_config);

    let initial_state = worker::get_initial_state(&dirs.savedata)?;
    let (nodes, _bootstrap_logs) = bootstrap::setup_nodes(&dirs.config).await;
    let ticks = tokio::spawn(tick(tx.clone()));

    let (tx_tox, rx_tox) = mpsc::channel();
    let (tx_io, rx_io) = mpsc::channel();

    let mut model = load(
        &dirs.config,
        ToxSelfInfo {
            tox_id: initial_state.tox_id,
            name: initial_state.name,
            status_msg: initial_state.status_message,
            status_type: initial_state.status_type,
        },
        initial_state.friends,
        initial_state.groups,
        initial_state.conferences,
        saved_config,
        runtime_config,
    );
    model.host_name = dirs.device;
    model.app = dirs.app;
    model.os = dirs.os;

    let tox = worker::spawn_tox(
        worker::Channels {
            tx: tx.clone(),
            tx_io: tx_io.clone(),
            actions: rx_tox,
        },
        dirs.savedata,
        &model.config,
        nodes,
        dirs.config.clone(),
        media,
    );

    let downloads = match &model.config.downloads_directory {
        Some(dir) => PathBuf::from(dir),
        None => dirs.downloads,
    };
    // The IO worker stops when its channels close.
    drop(io::spawn_io_worker(
        tx,
        tx_tox.clone(),
        rx_io,
        dirs.config,
        downloads,
    ));

    Ok((
        model,
        Runtime {
            tx_tox,
            tx_io,
            tox,
            ticks: Some(ticks),
        },
    ))
}

impl Runtime {
    /// Makes a runtime of workers that the caller started, without ticks.
    pub fn new(
        tx_tox: mpsc::Sender<ToxAction>,
        tx_io: mpsc::Sender<IOAction>,
        tox: JoinHandle<()>,
    ) -> Self {
        Self {
            tx_tox,
            tx_io,
            tox,
            ticks: None,
        }
    }

    /// Sends the Tox and IO commands of `cmds` to the workers and returns the
    /// commands that the app carries out.
    pub fn execute<V: View>(&self, model: &mut Model<V>, cmds: Vec<Cmd>) -> Vec<AppCmd> {
        let mut app = Vec::new();
        for cmd in effects(model, cmds) {
            match cmd {
                Cmd::Tox(action) => self.tx_tox.tell(action),
                Cmd::IO(action) => self.tx_io.tell(action),
                Cmd::App(AppCmd::ReloadTox) => self
                    .tx_tox
                    .tell(ToxAction::Reload(Box::new(model.config.clone()))),
                Cmd::App(cmd) => app.push(cmd),
            }
        }
        app
    }

    /// Sends `action` to the Tox worker as it is, also on a linked profile.
    pub fn send(&self, action: ToxAction) {
        self.tx_tox.tell(action);
    }

    /// Tells the workers to stop.
    pub fn stop(&self) {
        if let Some(ticks) = &self.ticks {
            ticks.abort();
        }
        self.tx_tox.tell(ToxAction::Shutdown);
    }

    /// Stops the workers and waits for the Tox worker to save the profile.
    pub async fn shutdown(&mut self) {
        self.stop();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Tox worker panics are already logged"
        )]
        let _ = (&mut self.tox).await;
    }

    /// Handles the messages left after the app stops. Waits for files that are
    /// still being copied into blobs, so their ends get recorded.
    pub fn drain<V: View, I>(
        &self,
        rx: &mpsc::Receiver<Msg<I>>,
        model: &mut Model<V>,
        mut update: impl FnMut(&mut Model<V>, Msg<I>) -> Vec<Cmd>,
    ) {
        while let Some(msg) = if model.session.finishing.is_empty() {
            rx.try_recv().ok()
        } else {
            rx.recv().ok()
        } {
            let cmds = update(model, msg);
            self.execute(model, cmds);
        }
        if model.session.account_dirty {
            let cmds = model.record_account();
            self.execute(model, cmds);
        }
    }
}

/// Returns the commands that `cmds` turn into on this profile. On a linked
/// profile, Tox only syncs with the home, which carries out the actions of the
/// account.
pub fn effects<V: View>(model: &mut Model<V>, cmds: Vec<Cmd>) -> Vec<Cmd> {
    match model.config.home {
        Some(home) => crate::sync::linked::redirect(model, home, cmds),
        None => cmds,
    }
}

async fn tick<I>(tx: mpsc::Sender<Msg<I>>) {
    loop {
        tokio::time::sleep(TICK_RATE).await;
        if tx.send(Msg::System(SystemEvent::Tick)).is_err() {
            break;
        }
    }
}
