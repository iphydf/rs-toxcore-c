#![deny(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::let_underscore_must_use,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unused_result_ok,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::wildcard_enum_match_arm
)]
#![forbid(unsafe_code)]

use blinc_app::WindowConfig;
use blinc_app::windowed::WindowedApp;
use blinc_theme::{BlincTheme, ColorScheme};
use directories::{ProjectDirs, UserDirs};
use std::error::Error;
use std::path::PathBuf;
use std::rc::Rc;
use tox_client::runtime::{Dirs, os_name};

fn main() -> Result<(), Box<dyn Error>> {
    let data_dir = ProjectDirs::from("", "", "rtox")
        .map(|dirs| dirs.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if let Err(e) = tox_client::utils::private_dir(&data_dir) {
        eprintln!("Can't make {} private: {e}", data_dir.display());
    }
    let dirs = Dirs {
        savedata: Some(data_dir.join("savedata.tox")),
        downloads: UserDirs::new()
            .as_ref()
            .and_then(|dirs| dirs.download_dir())
            .map_or_else(|| data_dir.join("downloads"), PathBuf::from),
        config: data_dir,
        device: host_name(),
        app: "rTox",
        os: os_name(),
    };

    let running = Rc::new(rtox::app::start(dirs)?);
    let config = WindowConfig {
        title: "rTox".to_owned(),
        width: 420,
        height: 800,
        resizable: true,
        ..WindowConfig::default()
    };
    WindowedApp::run_with_theme(config, BlincTheme::bundle(), ColorScheme::Dark, {
        let running = running.clone();
        move |ctx| running.build(ctx)
    })?;
    // The window is gone with its copy of rTox.
    let running = Rc::try_unwrap(running).map_err(|_| "the window still has rTox")?;
    running.stop();
    Ok(())
}

/// Returns the name of the machine, or an empty string if there is none.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .unwrap_or_default()
}
