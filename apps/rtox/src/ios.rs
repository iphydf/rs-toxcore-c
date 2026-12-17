//! The iOS app. Blinc's view controller calls `ios_app_init` when it loads.
//! After that, it builds rTox for every frame.
#![expect(
    unsafe_code,
    reason = "the view controller calls `ios_app_init` by its exported name"
)]

use crate::app::{Running, new_phone_config, start};
use blinc_theme::{ThemeState, detect_system_color_scheme};
use std::path::PathBuf;
use std::sync::{Once, OnceLock};
use tox_client::runtime::{Dirs, os_name};

/// The rTox of this process.
static RUNNING: OnceLock<Running> = OnceLock::new();

/// Returns the directories of rTox in the home directory of the app.
fn dirs() -> Dirs {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    let data_dir = home.join("Library/Application Support/rtox");
    if let Err(e) = tox_client::utils::private_dir(&data_dir) {
        eprintln!("Can't make {} private: {e}", data_dir.display());
    }
    Dirs {
        savedata: Some(data_dir.join("savedata.tox")),
        downloads: home.join("Documents"),
        config: data_dir,
        device: String::new(),
        app: "rTox",
        os: os_name(),
    }
}

/// Returns rTox. It starts rTox first if it doesn't run yet.
fn running() -> Option<&'static Running> {
    if let Some(running) = RUNNING.get() {
        return Some(running);
    }
    let dirs = dirs();
    if let Err(e) = new_phone_config(&dirs.config) {
        eprintln!("Can't write config.json: {e}");
    }
    match start(dirs) {
        Ok(running) => Some(RUNNING.get_or_init(|| running)),
        Err(e) => {
            eprintln!("Can't start: {e}");
            None
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn ios_app_init() {
    let Some(running) = running() else {
        return;
    };
    static THEME: Once = Once::new();
    THEME.call_once(|| ThemeState::init(crate::theme::bundle(), detect_system_color_scheme()));
    blinc_app::ios::register_rust_ui_builder(move |ctx| running.build(ctx));
}
