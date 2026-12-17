//! The Android app. The activity passes the directories, then the native
//! activity shows rTox in `android_main`. rTox runs once per process: Android
//! may end the activity and make a new one while the service keeps the process.
#![expect(
    unsafe_code,
    reason = "the activity calls these functions by their exported names"
)]

use crate::app::{Msg, Running, VISIBLE, new_phone_config, start, wake};
use crate::screens::parse_chat_key;
use crate::ui::{Pick, picked_input};
use android_activity::AndroidApp;
use blinc_core::native_bridge::{NativeValue, native_call};
use blinc_theme::{ThemeState, detect_system_color_scheme};
use jni::JNIEnv;
use jni::objects::{JObject, JString};
use jni::sys::jboolean;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, Once, OnceLock};
use tox_client::model::WindowId;
use tox_client::msg::SystemEvent;
use tox_client::runtime::Dirs;
use tox_client::utils::Tell;
use tracing_subscriber::filter::LevelFilter;

/// Directories from the activity. It passes them before rTox starts.
static DIRS: Mutex<Option<Dirs>> = Mutex::new(None);

/// The rTox of this process.
static RUNNING: OnceLock<Running> = OnceLock::new();

/// A chat from a notification. It waits for rTox to start.
static SHOW: Mutex<Option<WindowId>> = Mutex::new(None);

fn string(env: &mut JNIEnv, value: &JString) -> String {
    env.get_string(value).map(String::from).unwrap_or_default()
}

/// Sends `msg` to rTox if it runs.
fn tell(msg: Msg) {
    if let Some(running) = RUNNING.get() {
        running.sender().tell(msg);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_configure(
    mut env: JNIEnv,
    _activity: JObject,
    files: JString,
    downloads: JString,
    device: JString,
    os: JString,
) {
    let files = PathBuf::from(string(&mut env, &files));
    let dirs = Dirs {
        savedata: Some(files.join("savedata.tox")),
        downloads: PathBuf::from(string(&mut env, &downloads)),
        device: string(&mut env, &device),
        app: "rTox",
        os: string(&mut env, &os),
        config: files,
    };
    if let Ok(mut slot) = DIRS.lock() {
        *slot = Some(dirs);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_save(_env: JNIEnv, _activity: JObject) {
    tell(Msg::System(SystemEvent::Save));
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_picked(
    mut env: JNIEnv,
    _activity: JObject,
    path: JString,
    avatar: jboolean,
) {
    let path = PathBuf::from(string(&mut env, &path));
    let purpose = if avatar != 0 {
        Pick::Avatar
    } else {
        Pick::File
    };
    let out = path.with_file_name("avatar.png");
    tell(Msg::Input(picked_input(path, purpose, &out)));
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_show(
    mut env: JNIEnv,
    _activity: JObject,
    chat: JString,
) {
    let Some(window) = parse_chat_key(&string(&mut env, &chat)) else {
        return;
    };
    match RUNNING.get() {
        Some(running) => running
            .sender()
            .tell(Msg::System(SystemEvent::Show(window))),
        None => {
            if let Ok(mut slot) = SHOW.lock() {
                *slot = Some(window);
            }
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_wake(_env: JNIEnv, _activity: JObject) {
    wake();
}

#[unsafe(no_mangle)]
extern "system" fn Java_chat_tox_rtox_MainActivity_visible(
    _env: JNIEnv,
    _activity: JObject,
    visible: jboolean,
) {
    VISIBLE.store(visible != 0, Ordering::Relaxed);
    if visible != 0 {
        wake();
    }
}

/// Calls `name` of the activity with `on`.
fn switch(name: &str, on: bool) {
    let args = vec![NativeValue::Bool(on)];
    if let Err(e) = native_call::<(), _>("rtox", name, args) {
        log::warn!("No {name}: {e:?}");
    }
}

/// Returns true if we may use the microphone. With `ask`, Android asks the
/// user if we may not.
pub fn microphone(ask: bool) -> bool {
    native_call::<bool, _>("rtox", "microphone", vec![NativeValue::Bool(ask)]).unwrap_or(false)
}

/// Tells Android that we have a call, or no more. It keeps the microphone
/// during a call.
pub fn calling(on: bool) {
    switch("calling", on);
}

/// Switches Android to call mode or back.
pub fn in_call(on: bool) {
    switch("in_call", on);
}

/// Plays the call on the speaker instead of the earpiece, or back.
pub fn speaker(on: bool) {
    switch("speaker", on);
}

/// Returns rTox, started on the directories from the activity if it doesn't
/// run yet.
fn running() -> Option<&'static Running> {
    if let Some(running) = RUNNING.get() {
        return Some(running);
    }
    let Some(dirs) = DIRS.lock().ok().and_then(|mut slot| slot.take()) else {
        log::error!("The activity passed no directories");
        return None;
    };
    if let Err(e) = new_phone_config(&dirs.config) {
        log::warn!("Can't write config.json: {e}");
    }
    match start(dirs) {
        Ok(running) => Some(RUNNING.get_or_init(|| running)),
        Err(e) => {
            log::error!("Can't start: {e}");
            None
        }
    }
}

/// Forwards the log of Blinc to Android.
struct BlincLog;

impl Write for BlincLog {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        log::info!("{}", String::from_utf8_lossy(line).trim_end());
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts the log. Blinc's debug messages contain everything that we show and
/// type. We set up its log first, because then it can't do that itself.
fn init_log() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("rtox"),
    );
    let blinc = tracing_subscriber::fmt()
        .with_max_level(LevelFilter::INFO)
        .with_writer(|| BlincLog)
        .without_time()
        .with_ansi(false)
        .finish();
    let _ = tracing::subscriber::set_global_default(blinc);
}

#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    init_log();
    if let Err(e) = blinc_platform_android::init_android_native_bridge(&app) {
        log::warn!("No Blinc bridge: {e}");
    }
    let Some(running) = running() else {
        return;
    };
    if let Some(window) = SHOW.lock().ok().and_then(|mut slot| slot.take()) {
        running
            .sender()
            .tell(Msg::System(SystemEvent::Show(window)));
    }
    static THEME: Once = Once::new();
    THEME.call_once(|| ThemeState::init(crate::theme::bundle(), detect_system_color_scheme()));
    if let Err(e) = blinc_app::AndroidApp::run(app, move |ctx| running.build(ctx)) {
        log::error!("Blinc stopped: {e}");
    }
    // Save now. The process may end soon. rTox stays for the next activity.
    running.sender().tell(Msg::System(SystemEvent::Save));
}

/// The camera of the device. Kotlin films, then the frames go to the video
/// call.
pub mod camera {
    use super::switch;
    use crate::ui::{Actions, no_device};
    use crate::video::{rotate, video_range};
    use jni::JNIEnv;
    use jni::objects::{JByteArray, JObject};
    use jni::sys::jint;
    use std::sync::{Mutex, PoisonError, mpsc};
    use tox_client::call_bridge::Frame;
    use toxcore::types::{AvHeight, AvWidth};

    /// The frames of the video call while we film, and the screens that show
    /// a problem.
    static FILMED: Mutex<Option<(mpsc::SyncSender<Frame>, Actions)>> = Mutex::new(None);

    /// Starts filming. Android asks for the permission itself.
    pub fn start(frames: mpsc::SyncSender<Frame>, actions: Actions) {
        *FILMED.lock().unwrap_or_else(PoisonError::into_inner) = Some((frames, actions));
        switch("camera", true);
    }

    pub fn stop() {
        *FILMED.lock().unwrap_or_else(PoisonError::into_inner) = None;
        switch("camera", false);
    }

    /// Tells the screens that the camera doesn't film.
    #[unsafe(no_mangle)]
    extern "system" fn Java_chat_tox_rtox_Camera_failed(_env: JNIEnv, _camera: JObject) {
        if let Some((_, actions)) = FILMED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            no_device(actions, "camera");
        }
    }

    /// Takes an I420 frame of `width` by `height`. `rotation` turns it upright,
    /// in degrees clockwise.
    #[unsafe(no_mangle)]
    extern "system" fn Java_chat_tox_rtox_Camera_filmed(
        env: JNIEnv,
        _camera: JObject,
        data: JByteArray,
        width: jint,
        height: jint,
        rotation: jint,
    ) {
        let Some(frames) = FILMED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(frames, _)| frames.clone())
        else {
            return;
        };
        let (Ok(width), Ok(height), Ok(data)) = (
            u16::try_from(width),
            u16::try_from(height),
            env.convert_byte_array(&data),
        ) else {
            return;
        };
        let luma = usize::from(width) * usize::from(height);
        let chroma = usize::from(width).div_ceil(2) * usize::from(height).div_ceil(2);
        let (Some(y), Some(u), Some(v)) = (
            data.get(..luma),
            data.get(luma..luma + chroma),
            data.get(luma + chroma..luma + 2 * chroma),
        ) else {
            return;
        };
        // Android films with the full range of each byte.
        let frame = video_range(Frame {
            width: AvWidth(width),
            height: AvHeight(height),
            y: y.to_vec(),
            u: u.to_vec(),
            v: v.to_vec(),
        });
        let quarters = u32::try_from(rotation / 90).unwrap_or(0);
        // Tox is behind. Drop the frame.
        drop(frames.try_send(rotate(frame, quarters)));
    }
}
