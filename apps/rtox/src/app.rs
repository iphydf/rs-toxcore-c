use crate::screens::{Input, Model, Screens, back, handle_input, now_ms};
use crate::sound::DeviceSound;
use crate::ui::{Actions, Area, screen, summary};
use crate::video::{DeviceVideo, Pictures};
use blinc_app::windowed::WindowedContext;
use blinc_core::context_state::BlincContextState;
use blinc_layout::prelude::Div;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};
use tox_client::call_bridge::Media;
use tox_client::config::{self, Config};
use tox_client::model::{
    ConferenceReconcileInfo, FriendInfo, GroupReconcileInfo, InternalMessageId, Message,
    ToxSelfInfo, WindowId, initialize_model, load_history, open_account,
};
use tox_client::msg::{AppCmd, LogSeverity, SystemEvent};
use tox_client::runtime::{self, Dirs, Runtime};
use tox_client::sync::calls::ringing_here;
use tox_client::sync::event::Content;
use tox_client::sync::mute;
use tox_client::utils::Tell;
use toxcore::types::PublicKey;

/// A message for rTox. The input comes from the screens.
pub type Msg = tox_client::msg::Msg<Input>;

/// A running rTox: the model and the workers that it talks to.
pub struct App {
    pub model: Model,
    pub runtime: Runtime,
    pub config_dir: PathBuf,
}

impl App {
    /// Takes in `msg`.
    pub fn handle(&mut self, msg: Msg) {
        // rTox shows no console. The errors go to the log of the system.
        if let Msg::System(SystemEvent::Log {
            severity: LogSeverity::Error,
            message,
            ..
        }) = &msg
        {
            #[cfg(target_os = "android")]
            log::warn!("{message}");
            #[cfg(not(target_os = "android"))]
            eprintln!("{message}");
        }
        let next = self.model.domain.next_internal_id;
        let before = CallReport::of(&self.model);
        let cmds = tox_client::update::update(&mut self.model, msg, handle_input);
        for cmd in self.runtime.execute(&mut self.model, cmds) {
            self.carry_out(cmd);
        }
        for (window, title, text) in incoming(&self.model, next) {
            report(window, &title, &text);
        }
        CallReport::of(&self.model).report(&before, &self.model);
    }

    /// Handles the messages left after Tox stopped, e.g. files that are still
    /// copied into blobs.
    fn finish(&mut self, rx: &mpsc::Receiver<Msg>) {
        self.runtime.drain(rx, &mut self.model, |model, msg| {
            tox_client::update::update(model, msg, handle_input)
        });
    }

    fn carry_out(&mut self, cmd: AppCmd) {
        match cmd {
            AppCmd::SaveState => {
                if let Err(e) = config::save_config(&self.config_dir, &self.model.saved_config) {
                    self.model.ui.notice = Some(format!("Can't save the settings: {e}"));
                }
            }
            // Reloads happen in `Runtime::execute`. rTox has no screenshots,
            // redraws or quit command.
            AppCmd::Quit | AppCmd::Redraw | AppCmd::Screenshot(..) | AppCmd::ReloadTox => {}
        }
    }
}

/// Returns the new messages from others: chat, chat name and text. New
/// messages have IDs from `next` on.
pub fn incoming(model: &Model, next: InternalMessageId) -> Vec<(WindowId, String, String)> {
    let mut messages = Vec::new();
    for (window, conv) in &model.domain.conversations {
        let new = conv
            .messages
            .iter()
            .rev()
            .take_while(|msg| msg.internal_id >= next);
        let now = now_ms(model);
        let notifying = new.filter(|msg| {
            !msg.is_self
                && !is_call(model, *window, msg)
                && mute::notifies(model, *window, now, &summary(msg))
        });
        for msg in notifying {
            let name = match window {
                WindowId::Friend(pk) => model.friend_name(pk),
                WindowId::Group(_)
                | WindowId::Conference(_)
                | WindowId::Console
                | WindowId::Logs
                | WindowId::Files => conv.name.clone(),
            };
            let text = match window {
                WindowId::Friend(_) => summary(msg),
                WindowId::Group(_)
                | WindowId::Conference(_)
                | WindowId::Console
                | WindowId::Logs
                | WindowId::Files => format!("{}: {}", msg.sender, summary(msg)),
            };
            messages.push((*window, name, text));
        }
    }
    messages
}

/// Returns true if `msg` shows a call. The call rings by itself.
pub(crate) fn is_call(model: &Model, window: WindowId, msg: &Message) -> bool {
    model
        .message_events
        .get(&(window, msg.internal_id))
        .and_then(|recorded| model.events.get(&recorded.id))
        .is_some_and(|event| matches!(event.content, Content::Call { .. }))
}

/// Tells the system about a message from someone else. On Android, a
/// notification shows it while rTox is in the background.
fn report(window: WindowId, title: &str, text: &str) {
    #[cfg(target_os = "android")]
    if let Some(key) = crate::screens::chat_key(window) {
        use blinc_core::native_bridge::NativeValue;
        let args = vec![
            NativeValue::String(key),
            NativeValue::String(title.to_owned()),
            NativeValue::String(text.to_owned()),
        ];
        if let Err(e) = blinc_core::native_bridge::native_call::<(), _>("rtox", "message", args) {
            log::warn!("No notification: {e:?}");
        }
    }
    #[cfg(not(target_os = "android"))]
    let _unused = (window, title, text);
}

/// The state of calls for the system.
#[derive(PartialEq, Eq)]
struct CallReport {
    /// The friend that calls us.
    ringing: Option<PublicKey>,
    /// True while we have a call.
    calling: bool,
    /// True if the call plays on the speaker.
    speaker: bool,
}

impl CallReport {
    fn of(model: &Model) -> Self {
        Self {
            ringing: ringing_here(model).first().map(|(pk, _)| *pk),
            calling: model.session.call.is_some(),
            speaker: model.ui.speaker,
        }
    }

    /// Tells the system what changed since `before`.
    fn report(&self, before: &Self, model: &Model) {
        if self.ringing != before.ringing {
            ring(self.ringing.map(|pk| (pk, model.friend_name(&pk))));
        }
        #[cfg(target_os = "android")]
        {
            if self.calling != before.calling {
                crate::android::calling(self.calling);
            }
            if self.speaker != before.speaker {
                crate::android::speaker(self.speaker);
            }
        }
    }
}

/// Tells the system about a friend that calls us, or that nobody calls any
/// more. On Android, a notification shows the call while rTox is in the
/// background.
fn ring(caller: Option<(PublicKey, String)>) {
    #[cfg(target_os = "android")]
    {
        use blinc_core::native_bridge::NativeValue;
        let (key, name) = caller
            .and_then(|(pk, name)| Some((crate::screens::chat_key(WindowId::Friend(pk))?, name)))
            .unwrap_or_default();
        let args = vec![NativeValue::String(key), NativeValue::String(name)];
        if let Err(e) = blinc_core::native_bridge::native_call::<(), _>("rtox", "ringing", args) {
            log::warn!("No call notification: {e:?}");
        }
    }
    #[cfg(not(target_os = "android"))]
    let _unused = caller;
}

/// Locks `app`. A panic of another thread doesn't stop this.
fn lock(app: &Mutex<App>) -> MutexGuard<'_, App> {
    app.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Makes the model of the account. rTox shows the history of the chats.
pub fn load(
    config_dir: &Path,
    self_info: ToxSelfInfo,
    friends: Vec<FriendInfo>,
    groups: Vec<GroupReconcileInfo>,
    conferences: Vec<ConferenceReconcileInfo>,
    saved_config: Config,
    runtime_config: Config,
) -> Model {
    let home = saved_config.home;
    open_account(self_info, friends, home, |self_info, friends| {
        let mut model = initialize_model(
            self_info,
            friends,
            groups,
            conferences,
            saved_config,
            runtime_config,
            Screens::default(),
        );
        load_history(&mut model, config_dir);
        model
    })
}

/// The time between wakes for ticks alone. Ticks come every 200 ms. The client
/// resends messages only every 5 s. Each wake builds the screens again.
const TICK_WAKE: Duration = Duration::from_secs(5);

/// The time between wakes for ticks alone during a call. The time of the call
/// counts seconds.
const CALL_WAKE: Duration = Duration::from_secs(1);

/// Handles every message from `rx`, then wakes the screens. Ticks alone wake
/// them only every `TICK_WAKE`. This works without the screens too, e.g. in the
/// background on Android.
fn run(app: Arc<Mutex<App>>, rx: mpsc::Receiver<Msg>) {
    let mut woken = Instant::now();
    for msg in &rx {
        if matches!(msg, Msg::System(SystemEvent::Quit)) {
            lock(&app).finish(&rx);
            return;
        }
        let tick = matches!(msg, Msg::System(SystemEvent::Tick));
        let every = {
            let mut app = lock(&app);
            app.handle(msg);
            match &app.model.session.call {
                Some(call) if call.connected_at.is_some() => CALL_WAKE,
                Some(_) | None => TICK_WAKE,
            }
        };
        if !tick || woken.elapsed() >= every {
            woken = Instant::now();
            wake();
        } else if WANTED.load(Ordering::Relaxed) && VISIBLE.load(Ordering::Relaxed) {
            request();
        }
    }
}

/// True if the screens wait for a build. Blinc can lose a request while Android
/// brings the window back.
static WANTED: AtomicBool = AtomicBool::new(false);

/// True if the screens are on show. Only then can they build.
pub static VISIBLE: AtomicBool = AtomicBool::new(true);

/// Builds the screens again from the model. We ask on each tick until they
/// build.
pub fn wake() {
    WANTED.store(true, Ordering::Relaxed);
    request();
}

fn request() {
    if let Some(state) = BlincContextState::try_get() {
        state.request_rebuild();
    }
    redraw();
}

/// Draws the screens again without building them, e.g. for a new video
/// picture.
pub fn redraw() {
    if let Some(scheduler) = blinc_animation::try_get_scheduler() {
        scheduler.request_redraw();
    }
}

/// A started rTox.
pub struct Running {
    app: Arc<Mutex<App>>,
    tell: Actions,
    tx: mpsc::Sender<Msg>,
    tokio: tokio::runtime::Runtime,
    pictures: Pictures,
    /// The thread that handles the messages.
    update: std::thread::JoinHandle<()>,
}

/// Writes the config of a new profile on a phone. It uses TCP only, which
/// uses less battery.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn new_phone_config(config_dir: &Path) -> std::io::Result<()> {
    if config_dir.join("config.json").exists() {
        return Ok(());
    }
    let config = Config {
        udp_enabled: false,
        ..Config::default()
    };
    config::save_config(config_dir, &config)
}

/// Starts rTox on the profile in `dirs`.
pub fn start(dirs: Dirs) -> Result<Running, Box<dyn Error>> {
    let config_dir = dirs.config.clone();
    let tokio = tokio::runtime::Runtime::new()?;
    let (tx, rx) = mpsc::channel::<Msg>();
    let tell: Actions = Arc::new({
        let tx = tx.clone();
        move |input| tx.tell(Msg::Input(input))
    });
    let pictures = Pictures::default();
    let media = Media {
        sound: Some(Box::new(DeviceSound::new(tell.clone()))),
        video: Some(Box::new(DeviceVideo::new(tell.clone(), pictures.clone()))),
    };
    let (model, runtime) = tokio.block_on(runtime::start(dirs, media, |_| {}, load, tx.clone()))?;
    let app = Arc::new(Mutex::new(App {
        model,
        runtime,
        config_dir,
    }));
    let update = std::thread::spawn({
        let app = app.clone();
        move || run(app, rx)
    });
    // The back gesture closes the menu or goes to the parent screen. The Back
    // button does too.
    blinc_layout::back_handler::push_back_handler({
        let app = app.clone();
        let tell = tell.clone();
        move || {
            let input = back(&lock(&app).model);
            input.map(|input| tell(input)).is_some()
        }
    });
    Ok(Running {
        app,
        tell,
        tx,
        tokio,
        pictures,
        update,
    })
}

impl Running {
    /// Builds the screen for the window of `ctx`.
    pub fn build(&self, ctx: &WindowedContext) -> Div {
        let (top, _right, bottom, _left) = ctx.safe_area;
        let area = Area {
            width: ctx.width,
            height: ctx.height,
            top,
            bottom: bottom.max(ctx.keyboard_inset),
        };
        WANTED.store(false, Ordering::Relaxed);
        screen(&lock(&self.app).model, &self.tell, area, &self.pictures)
    }

    /// Returns the queue for system messages. One example is a save before the
    /// app goes to the background.
    pub fn sender(&self) -> mpsc::Sender<Msg> {
        self.tx.clone()
    }

    /// Records the last account changes, stops the workers and waits for them.
    pub fn stop(self) {
        let Self {
            app,
            tx,
            tokio,
            update,
            ..
        } = self;
        {
            let mut app = lock(&app);
            let app = &mut *app;
            if app.model.session.account_dirty {
                let cmds = app.model.record_account();
                for cmd in app.runtime.execute(&mut app.model, cmds) {
                    app.carry_out(cmd);
                }
            }
            tokio.block_on(app.runtime.shutdown());
        }
        // Let the update thread handle the last messages and end.
        tx.tell(Msg::System(SystemEvent::Quit));
        if update.join().is_err() {
            eprintln!("The update thread panicked");
        }
        // The app has the last sender of IO actions. The IO worker ends with
        // it, and the tokio runtime waits for the IO worker.
        drop(app);
        drop(tokio);
    }
}
