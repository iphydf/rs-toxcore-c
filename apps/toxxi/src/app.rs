use crate::model::Model;
use crate::msg::Msg;
use crate::ui::draw;
use crate::update::{shows, update};
use ratatui::Terminal;
use ratatui::backend::Backend;
use std::error::Error;
use std::path::PathBuf;
use std::sync::mpsc;
use tox_client::call_bridge::Media;
use tox_client::config::{self, Config};
use tox_client::model::ConsoleMessageType;
use tox_client::msg::{AppCmd, Cmd};
use tox_client::runtime::{self, Runtime};

pub struct AppContext {
    pub runtime: Runtime,
    pub savedata_path: Option<PathBuf>,
    pub config_dir: PathBuf,
    pub screenshots_dir: PathBuf,
}

#[derive(Default)]
pub struct ExecutionResult {
    pub should_quit: bool,
    pub needs_redraw: bool,
    pub screenshot_params: Option<(String, Option<u16>, Option<u16>)>,
}

impl AppContext {
    /// Handles the messages left after the app stops. Waits for files that are
    /// still being copied into blobs, so their ends get recorded.
    pub async fn drain(&mut self, rx: &mpsc::Receiver<Msg>, model: &mut Model) {
        self.runtime.drain(rx, model, crate::update::update);
    }

    pub async fn execute(&mut self, cmds: Vec<Cmd>, model: &mut Model) -> ExecutionResult {
        let mut result = ExecutionResult::default();
        for cmd in self.runtime.execute(model, cmds) {
            match cmd {
                AppCmd::Quit => {
                    self.runtime.shutdown().await;
                    result.should_quit = true;
                }
                AppCmd::Redraw => {
                    result.needs_redraw = true;
                }
                AppCmd::SaveState => {
                    let saved = crate::model::save_state(&self.config_dir, model)
                        .and_then(|()| config::save_config(&self.config_dir, &model.saved_config));
                    if let Err(e) = saved {
                        model.add_console_message(
                            ConsoleMessageType::Error,
                            format!("Failed to save the state: {e}"),
                        );
                    }
                }
                AppCmd::Screenshot(path, cols, rows) => {
                    result.screenshot_params = Some((path, cols, rows));
                }
                // Reloads happen in `Runtime::execute`.
                AppCmd::ReloadTox => {}
            }
        }
        result
    }
}

pub struct Dirs {
    pub client: runtime::Dirs,
    pub screenshots: PathBuf,
}

/// Runs the event loop on `terminal` until shutdown, processing messages from
/// `rx` (with `tx` cloned to worker threads). `adjust` modifies runtime config
/// for this session only.
pub async fn run<B: Backend>(
    terminal: &mut Terminal<B>,
    dirs: Dirs,
    adjust: impl FnOnce(&mut Config),
    (tx, rx): (mpsc::Sender<Msg>, mpsc::Receiver<Msg>),
) -> Result<(), Box<dyn Error>>
where
    B::Error: 'static,
{
    let savedata_path = dirs.client.savedata.clone();
    let config_dir = dirs.client.config.clone();
    let (mut model, runtime) = runtime::start(
        dirs.client,
        Media::default(),
        adjust,
        crate::model::load_or_initialize,
        tx,
    )
    .await?;
    let mut ctx = AppContext {
        runtime,
        savedata_path,
        config_dir,
        screenshots_dir: dirs.screenshots,
    };

    model.add_console_message(ConsoleMessageType::Info, "Welcome to Toxxi!".to_owned());
    model.add_console_message(
        ConsoleMessageType::Info,
        format!("Tox ID: {}", model.domain.tox_id),
    );
    if let Some(path) = &ctx.savedata_path {
        model.add_console_message(
            ConsoleMessageType::Info,
            format!("Profile path: {:?}", path),
        );
    }
    terminal.draw(|f| draw(f, &mut model))?;

    'running: while let Ok(first_msg) = rx.recv() {
        let mut batch = vec![first_msg];
        while let Ok(msg) = rx.try_recv() {
            batch.push(msg);
        }

        let mut redraw = false;
        for msg in batch {
            redraw |= shows(&model, &msg);

            let cmds = update(&mut model, msg);
            let res = ctx.execute(cmds, &mut model).await;
            if res.needs_redraw {
                terminal.clear()?;
            }

            if let Some((path_str, cols, rows)) = res.screenshot_params {
                crate::screenshot::handle_screenshot(
                    &mut model,
                    &ctx.screenshots_dir,
                    path_str,
                    cols,
                    rows,
                    terminal.size().ok(),
                );
            }

            if res.should_quit {
                break 'running;
            }
        }

        if redraw {
            terminal.draw(|f| draw(f, &mut model))?;
        }
    }

    // Save the changes of the last messages.
    ctx.drain(&rx, &mut model).await;

    crate::model::save_state(&ctx.config_dir, &model)?;
    config::save_config(&ctx.config_dir, &model.saved_config)?;

    Ok(())
}
