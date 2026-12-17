use crate::commands;
use crate::completion;
use crate::model::{InputMode, Model, Windows};
use crate::msg::Msg;
use crate::widgets::{
    EmojiPickerState, InputBoxState, Outcome, QuickSwitcherItem, QuickSwitcherState,
};
use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyModifiers, MouseEventKind};
use std::time::Duration;
use tox_client::model::{ConsoleMessageType, MessageStatus, TransferStatus, WindowId};
use tox_client::msg::{AppCmd, Cmd, IOAction, SystemEvent, ToxAction, ToxEvent};
use tox_client::update::{accept_file, blocked_ranges, cancel_transfer, receive_file, send_text};
use toxcore::types::{FileControl, FileId, MessageType, PublicKey};

struct SelectedFile {
    pk: PublicKey,
    file_id: FileId,
    name: String,
    size: u64,
    incoming: bool,
    acceptable: bool,
    /// Whether it can still be paused or cancelled.
    open: bool,
}

/// Handles the navigation keys that the Files window shares with chats.
fn navigate_files(
    model: &mut Model,
    id: WindowId,
    code: KeyCode,
    count: usize,
    selected: Option<SelectedFile>,
) -> Vec<Cmd> {
    let list = &mut model.ui.window_state.entry(id).or_default().msg_list_state;
    let (file, control) = match (code, selected) {
        (KeyCode::Up, _) => {
            list.select_previous();
            return Vec::new();
        }
        (KeyCode::Down, _) => {
            list.select_next(count);
            return Vec::new();
        }
        (KeyCode::Enter | KeyCode::Char('i'), _) => {
            model.ui.ui_mode = crate::model::UiMode::Chat;
            return Vec::new();
        }
        (KeyCode::Char('x'), Some(file)) if file.open => {
            return cancel_transfer(model, file.pk, file.file_id);
        }
        (KeyCode::Char('p'), Some(file)) if file.open => {
            let is_paused = model
                .domain
                .file_transfers
                .get(&file.file_id)
                .is_some_and(|p| p.status == TransferStatus::Paused);
            let control = if is_paused {
                FileControl::Resume
            } else {
                FileControl::Pause
            };
            (file, control)
        }
        _ => return Vec::new(),
    };
    vec![Cmd::Tox(ToxAction::FileControl(
        file.pk,
        file.file_id,
        control,
    ))]
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "other mouse events do nothing"
)]
fn handle_mouse(model: &mut Model, kind: MouseEventKind) -> Vec<Cmd> {
    match kind {
        MouseEventKind::ScrollUp => {
            model.scroll_up(1);
            scrolled_up(model)
        }
        MouseEventKind::ScrollDown => {
            model.scroll_down(1);
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// On a linked profile, scrolling to the top of a chat fetches older messages
/// from the home.
fn scrolled_up(model: &mut Model) -> Vec<Cmd> {
    let id = model.active_window_id();
    match model.config.home {
        Some(home) if model.at_top(id) => tox_client::sync::linked::older(model, home, id),
        _ => Vec::new(),
    }
}

fn prefill_file_accept(model: &mut Model, file: &SelectedFile) {
    model.ui.input_state.set_value(format!(
        "/file accept {} {} {}",
        tox_client::utils::short_key(&file.pk),
        file.file_id,
        file.name
    ));
    set_cursor_to_end(&mut model.ui.input_state);
    model.ui.ui_mode = crate::model::UiMode::Chat;
}

fn get_text_string(input: &InputBoxState) -> String {
    input.text.clone()
}

fn set_cursor_to_end(input: &mut InputBoxState) {
    input.cursor_pos = input.text.len();
}

/// Returns true if `msg` can change the screen. Tox logs only show in the Logs
/// window.
pub fn shows(model: &Model, msg: &Msg) -> bool {
    !matches!(msg, Msg::Tox(ToxEvent::Log { .. })) || model.active_window_id() == WindowId::Logs
}

#[cfg_attr(tokstyle, tokstyle::pure)]
pub fn update(model: &mut Model, msg: Msg) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    if matches!(msg, Msg::System(SystemEvent::Tick)) {
        let paused = model.ui.last_typing_activity.is_none_or(|last| {
            model.time_provider.now().duration_since(last) > Duration::from_secs(3)
        });
        if let Some(pk) = model.ui.typing_to
            && (paused || model.active_window_id() != WindowId::Friend(pk))
        {
            cmds.extend(stop_typing(model));
        }
    }
    cmds.extend(tox_client::update::update(model, msg, handle_input));
    cmds
}

fn handle_input(model: &mut Model, event: CrosstermEvent) -> Vec<Cmd> {
    match event {
        CrosstermEvent::Key(key) => {
            model.read_active();
            handle_key_event(model, key)
        }
        CrosstermEvent::Mouse(mouse) => handle_mouse(model, mouse.kind),
        CrosstermEvent::Paste(text) => {
            model.read_active();
            model.ui.input_state.insert_str(&text);
            update_typing_status(model)
        }
        CrosstermEvent::FocusGained | CrosstermEvent::FocusLost | CrosstermEvent::Resize(..) => {
            Vec::new()
        }
    }
}
fn handle_key_event(model: &mut Model, key: crossterm::event::KeyEvent) -> Vec<Cmd> {
    if model.ui.qr.take().is_some() {
        return vec![];
    }

    if key.code == KeyCode::Esc {
        if model.ui.command_menu.is_some() {
            model.ui.command_menu = None;
        } else if model.ui.quick_switcher.is_some() {
            model.ui.quick_switcher = None;
        } else if let Some(state) = &mut model.ui.emoji_picker {
            // Esc cancels the hide confirmation or closes the picker.
            if state.confirming.take().is_none() {
                model.ui.emoji_picker = None;
            }
        } else if model.ui.completion.active {
            model.ui.completion.active = false;
        } else {
            model.ui.ui_mode = match model.ui.ui_mode {
                crate::model::UiMode::Chat => crate::model::UiMode::Navigation,
                crate::model::UiMode::Navigation => crate::model::UiMode::Chat,
            };
            if model.ui.ui_mode == crate::model::UiMode::Navigation {
                let id = model.active_window_id();
                let count = model.total_messages_for(id);
                let state = model.ui.window_state.entry(id).or_default();
                if state.msg_list_state.selected_index.is_none() && count > 0 {
                    state.msg_list_state.selected_index = Some(count - 1);
                }
            }
        }
        return vec![];
    }

    if let Some(state) = &mut model.ui.quick_switcher {
        #[expect(clippy::wildcard_enum_match_arm, reason = "other keys do nothing")]
        match key.code {
            KeyCode::Up => {
                state.previous();
                return vec![];
            }
            KeyCode::Down => {
                state.next();
                return vec![];
            }
            KeyCode::Enter => {
                if let Some(selected_idx) = state.list_state.selected() {
                    let filtered = state.filtered_items();
                    if let Some(item) = filtered.get(selected_idx)
                        && let Some(pos) =
                            model.ui.window_ids.iter().position(|w| *w == item.window)
                    {
                        model.set_active_window(pos);
                    }
                }
                model.ui.quick_switcher = None;
                return vec![];
            }
            _ => {
                state
                    .input_state
                    .handle_event(&ratatui::crossterm::event::Event::Key(key));
                // Reset the selection when the filter changes.
                if matches!(
                    key.code,
                    KeyCode::Char(_) | KeyCode::Backspace | KeyCode::Delete
                ) {
                    state.list_state.select(Some(0));
                }
                return vec![];
            }
        };
    }

    if let Some(state) = &mut model.ui.emoji_picker {
        let hidden = &model.config.hidden_emojis;
        if let Some(emoji) = state.confirming.take() {
            #[expect(clippy::wildcard_enum_match_arm, reason = "other keys do nothing")]
            return match key.code {
                KeyCode::Backspace | KeyCode::Enter => set_emojis_hidden(model, &[&emoji], true),
                _ => vec![],
            };
        }
        #[expect(clippy::wildcard_enum_match_arm, reason = "other keys do nothing")]
        match key.code {
            KeyCode::Up => {
                state.previous(state.grid_state.cols, hidden);
                return vec![];
            }
            KeyCode::Down => {
                state.next(state.grid_state.cols, hidden);
                return vec![];
            }
            KeyCode::Left => {
                state.previous_item(hidden);
                return vec![];
            }
            KeyCode::Right => {
                state.next_item(hidden);
                return vec![];
            }
            KeyCode::Enter => {
                if let Some(emoji) = state.get_selected_emoji(hidden) {
                    model.ui.input_state.insert_str(&emoji);
                }
                model.ui.emoji_picker = None;
                return vec![];
            }
            KeyCode::Tab => {
                state.showing_hidden = !state.showing_hidden;
                state.selected_index = 0;
                return vec![];
            }
            KeyCode::Backspace if state.input_state.text.is_empty() => {
                let Some(emoji) = state.get_selected_emoji(hidden) else {
                    return vec![];
                };
                if state.showing_hidden {
                    return set_emojis_hidden(model, &[&emoji], false);
                }
                state.confirming = Some(emoji);
                return vec![];
            }
            _ => {
                state
                    .input_state
                    .handle_event(&ratatui::crossterm::event::Event::Key(key));
                if matches!(
                    key.code,
                    KeyCode::Char(_) | KeyCode::Backspace | KeyCode::Delete
                ) {
                    state.selected_index = 0;
                }
                return vec![];
            }
        };
    }

    if let Some(state) = &mut model.ui.command_menu {
        #[expect(clippy::wildcard_enum_match_arm, reason = "other keys do nothing")]
        match key.code {
            KeyCode::Up => {
                state.previous();
                return vec![];
            }
            KeyCode::Down => {
                state.next();
                return vec![];
            }
            KeyCode::Tab => {
                if let Some(completion) = state.complete() {
                    model.ui.input_state.set_value(completion);
                    set_cursor_to_end(&mut model.ui.input_state);
                    // Outcome::Changed updates the filter.
                }
                return vec![];
            }
            _ => {}
        };
    }

    use ratatui::crossterm::event::Event;

    let mut cmds = Vec::new();

    if model.ui.ui_mode == crate::model::UiMode::Navigation {
        let id = model.active_window_id();

        let selected_index = model
            .ui
            .window_state
            .entry(id)
            .or_default()
            .msg_list_state
            .selected_index;

        if id == WindowId::Files {
            let transfers = model.domain.file_transfers_listed();
            let count = transfers.len();
            let selected =
                selected_index
                    .and_then(|idx| transfers.get(idx))
                    .map(|&(file_id, progress)| SelectedFile {
                        pk: progress.friend_pk,
                        file_id: *file_id,
                        name: progress.filename.clone(),
                        size: progress.total_size,
                        incoming: progress.is_receiving,
                        acceptable: progress.is_receiving,
                        open: true,
                    });

            match (key.code, selected) {
                (KeyCode::Char('a'), Some(file)) if file.acceptable => {
                    cmds.extend(accept_file(model, file.pk, file.file_id));
                }
                (KeyCode::Char('o'), Some(file)) if file.incoming => {
                    prefill_file_accept(model, &file);
                }
                (code, selected) => cmds.extend(navigate_files(model, id, code, count, selected)),
            }
            return cmds;
        }

        let count = model.total_messages_for(id);
        let selected = selected_index
            .and_then(|idx| model.domain.conversations.get(&id)?.messages.get(idx))
            .and_then(|msg| match (id, &msg.content) {
                (
                    WindowId::Friend(pk),
                    tox_client::model::MessageContent::FileTransfer {
                        file_id: Some(file_id),
                        name,
                        size,
                        is_incoming,
                        ..
                    },
                ) => Some(SelectedFile {
                    pk,
                    file_id: *file_id,
                    name: name.clone(),
                    size: *size,
                    incoming: *is_incoming,
                    acceptable: *is_incoming && msg.status != MessageStatus::Received,
                    open: matches!(msg.status, MessageStatus::Incoming | MessageStatus::Pending),
                }),
                _ => None,
            });

        match (key.code, selected) {
            (KeyCode::Char('a'), Some(file)) if file.acceptable => {
                cmds.extend(receive_file(file.pk, file.file_id, file.name, file.size));
            }
            (KeyCode::Char('o'), Some(file)) if file.incoming => {
                prefill_file_accept(model, &file);
            }
            (code, selected) => cmds.extend(navigate_files(model, id, code, count, selected)),
        }
        return cmds;
    }

    #[expect(clippy::wildcard_enum_match_arm, reason = "other keys do nothing")]
    match key.code {
        KeyCode::Char('t') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.ui.input_mode = match model.ui.input_mode {
                InputMode::SingleLine => InputMode::MultiLine,
                InputMode::MultiLine => InputMode::SingleLine,
            };
            return cmds;
        }
        KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            if model.ui.input_mode == InputMode::MultiLine {
                model.ui.completion.active = false;
                model.ui.command_menu = None;
                let input_line = get_text_string(&model.ui.input_state);
                if !input_line.is_empty() {
                    model.ui.input_state.clear();
                    model.ui.history_index = None;
                    if model.ui.input_history.last() != Some(&input_line) {
                        model.ui.input_history.push(input_line.clone());
                    }
                    cmds.extend(handle_enter(model, &input_line));
                }
                return cmds;
            }
        }
        KeyCode::Enter => {
            let send_msg = match model.ui.input_mode {
                InputMode::SingleLine => !key.modifiers.contains(KeyModifiers::ALT),
                InputMode::MultiLine => {
                    key.modifiers.contains(KeyModifiers::CONTROL)
                        || key.modifiers.contains(KeyModifiers::ALT)
                }
            };

            if !send_msg {
                model.ui.completion.active = false;
                model.ui.command_menu = None;
                model.ui.input_state.insert_char('\n');
                cmds.extend(update_typing_status(model));
                return cmds;
            } else {
                model.ui.completion.active = false;
                model.ui.command_menu = None;
                let input_line = get_text_string(&model.ui.input_state);
                if !input_line.is_empty() {
                    model.ui.input_state.clear();
                    model.ui.history_index = None;
                    if model.ui.input_history.last() != Some(&input_line) {
                        model.ui.input_history.push(input_line.clone());
                    }
                    cmds.extend(handle_enter(model, &input_line));
                }
                return cmds;
            }
        }
        KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            let next = (model.ui.active_window_index + 1) % model.ui.window_ids.len();
            model.set_active_window(next);
            return cmds;
        }
        KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            let prev = if model.ui.active_window_index > 0 {
                model.ui.active_window_index - 1
            } else {
                model.ui.window_ids.len() - 1
            };
            model.set_active_window(prev);
            return cmds;
        }
        KeyCode::BackTab | KeyCode::Char(' ')
            if key.code == KeyCode::BackTab || key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            let mut items = Vec::new();

            for (window, description) in [
                (WindowId::Console, "System Status & Console"),
                (WindowId::Logs, "Tox Core Logs"),
                (WindowId::Files, "File Manager"),
            ] {
                items.push(QuickSwitcherItem {
                    window,
                    name: model.window_name(window),
                    description: description.to_owned(),
                    prefix: ">".to_owned(),
                });
            }

            let friends = model.domain.friends.keys().map(|pk| WindowId::Friend(*pk));
            let chats = |group: bool| {
                model
                    .domain
                    .conversations
                    .keys()
                    .filter(move |id| match id {
                        WindowId::Group(_) => group,
                        WindowId::Conference(_) => !group,
                        WindowId::Console
                        | WindowId::Friend(_)
                        | WindowId::Logs
                        | WindowId::Files => false,
                    })
                    .copied()
            };
            let windows = [
                model.by_name(friends.collect()),
                model.by_name(chats(true).collect()),
                model.by_name(chats(false).collect()),
            ];
            let topic = |window| {
                model
                    .domain
                    .conversations
                    .get(&window)
                    .and_then(|conv| conv.topic.clone())
                    .unwrap_or_default()
            };
            for window in windows.into_iter().flatten() {
                let (prefix, description) = match window {
                    WindowId::Friend(pk) => {
                        ("f", format!("{:?}", model.domain.friends[&pk].connection))
                    }
                    WindowId::Group(_) => ("g", topic(window)),
                    WindowId::Console
                    | WindowId::Conference(_)
                    | WindowId::Logs
                    | WindowId::Files => ("c", topic(window)),
                };
                items.push(QuickSwitcherItem {
                    window,
                    name: model.window_name(window),
                    description,
                    prefix: prefix.to_owned(),
                });
            }

            model.ui.quick_switcher = Some(QuickSwitcherState::new(items));
            return cmds;
        }
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            if model.ui.input_state.selection.is_none() {
                model.ui.input_state.clear();
                model.ui.completion.active = false;
                model.ui.command_menu = None;
                return cmds;
            }
        }
        KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.ui.input_state.delete_word_left();
            cmds.extend(update_typing_status(model));
            return cmds;
        }
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.ui.input_state.delete_to_start();
            cmds.extend(update_typing_status(model));
            return cmds;
        }
        KeyCode::Char('l') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            cmds.push(Cmd::App(AppCmd::Redraw));
            return cmds;
        }
        KeyCode::Char('f') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            let window_id = WindowId::Files;
            if !model.ui.window_ids.contains(&window_id) {
                model.ui.window_ids.push(window_id);
            }
            if let Some(pos) = model.ui.window_ids.iter().position(|&w| w == window_id) {
                model.set_active_window(pos);
            }
            return cmds;
        }
        KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.ui.emoji_picker = Some(EmojiPickerState::new());
            return cmds;
        }
        KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.ui.completion.active = false;
            model.ui.input_state.insert_newline();
            cmds.extend(update_typing_status(model));
            return cmds;
        }
        KeyCode::Char('b') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            let id = model.active_window_id();
            if matches!(id, WindowId::Group(_) | WindowId::Conference(_)) {
                let state = model.ui.window_state.entry(id).or_default();
                state.show_peers = !state.show_peers;
            }
            return cmds;
        }
        KeyCode::Char(c) if key.modifiers.contains(KeyModifiers::ALT) => {
            if let Some(d) = c.to_digit(10) {
                model.set_active_window(d as usize);
            }
            return cmds;
        }
        KeyCode::Tab => {
            if !model.ui.completion.active {
                let val = get_text_string(&model.ui.input_state);
                if !val.starts_with('/') {
                    let candidates = completion::complete_text(&val, model);
                    if !candidates.is_empty() {
                        model.ui.completion.active = true;
                        model.ui.completion.candidates = candidates;
                        model.ui.completion.index = 0;
                        model.ui.completion.original_input = val;
                        apply_completion(model);
                    }
                }
            } else {
                model.ui.completion.index =
                    (model.ui.completion.index + 1) % model.ui.completion.candidates.len();
                apply_completion(model);
            }
            return cmds;
        }
        KeyCode::Up => {
            if model.ui.completion.active {
                let is_emoji_grid = !model.ui.completion.candidates.is_empty()
                    && model
                        .ui
                        .completion
                        .candidates
                        .iter()
                        .all(|c| crate::emojis::is_emoji(c));

                if is_emoji_grid {
                    let cols = 10;
                    if model.ui.completion.index >= cols {
                        model.ui.completion.index -= cols;
                    }
                } else {
                    model.ui.completion.index = if model.ui.completion.index > 0 {
                        model.ui.completion.index - 1
                    } else {
                        model.ui.completion.candidates.len() - 1
                    };
                }
                apply_completion(model);
                return cmds;
            } else {
                let is_multiline = model.ui.input_mode == crate::model::InputMode::MultiLine;
                let (_cursor_x, cursor_y) = model.ui.input_state.cursor();

                if is_multiline && cursor_y > 0 {
                    model
                        .ui
                        .input_state
                        .move_cursor_up(key.modifiers.contains(KeyModifiers::SHIFT));
                    cmds.extend(update_typing_status(model));
                    return cmds;
                } else {
                    history_up(model);
                    return cmds;
                }
            }
        }
        KeyCode::Down => {
            if model.ui.completion.active {
                let is_emoji_grid = !model.ui.completion.candidates.is_empty()
                    && model
                        .ui
                        .completion
                        .candidates
                        .iter()
                        .all(|c| crate::emojis::is_emoji(c));

                if is_emoji_grid {
                    let cols = 10;
                    if model.ui.completion.index + cols < model.ui.completion.candidates.len() {
                        model.ui.completion.index += cols;
                    }
                } else {
                    model.ui.completion.index =
                        (model.ui.completion.index + 1) % model.ui.completion.candidates.len();
                }
                apply_completion(model);
                return cmds;
            } else {
                let is_multiline = model.ui.input_mode == crate::model::InputMode::MultiLine;
                let (_cursor_x, cursor_y) = model.ui.input_state.cursor();
                let line_count = model.ui.input_state.lines.len();
                let last_line_idx = line_count.saturating_sub(1);

                if is_multiline && cursor_y < last_line_idx {
                    model
                        .ui
                        .input_state
                        .move_cursor_down(key.modifiers.contains(KeyModifiers::SHIFT));
                    cmds.extend(update_typing_status(model));
                    return cmds;
                } else {
                    history_down(model);
                    return cmds;
                }
            }
        }
        KeyCode::Left if model.ui.completion.active => {
            let is_emoji_grid = !model.ui.completion.candidates.is_empty()
                && model
                    .ui
                    .completion
                    .candidates
                    .iter()
                    .all(|c| crate::emojis::is_emoji(c));
            if is_emoji_grid {
                if model.ui.completion.index > 0 {
                    model.ui.completion.index -= 1;
                    apply_completion(model);
                }
                return cmds;
            }
        }
        KeyCode::Right => {
            if model.ui.completion.active {
                let is_emoji_grid = !model.ui.completion.candidates.is_empty()
                    && model
                        .ui
                        .completion
                        .candidates
                        .iter()
                        .all(|c| crate::emojis::is_emoji(c));
                if is_emoji_grid
                    && model.ui.completion.index + 1 < model.ui.completion.candidates.len()
                {
                    model.ui.completion.index += 1;
                    apply_completion(model);
                }
                return cmds;
            } else {
                // Don't wrap to the next line in single-line mode.
                if model.ui.input_mode == crate::model::InputMode::SingleLine
                    && !model.ui.input_state.lines.is_empty()
                {
                    let (cursor_x, cursor_y) = model.ui.input_state.cursor();
                    let line_len = model
                        .ui
                        .input_state
                        .lines
                        .get(cursor_y)
                        .map(|l| {
                            l.graphemes
                                .last()
                                .map(|g| usize::from(g.screen_x) + g.width)
                                .unwrap_or(0)
                        })
                        .unwrap_or(0);
                    if cursor_x >= line_len {
                        return cmds;
                    }
                }
            }
        }
        KeyCode::PageUp => {
            if key.modifiers.contains(KeyModifiers::SHIFT) {
                model.scroll_top();
            } else {
                let id = model.active_window_id();
                let height = model
                    .ui
                    .window_state
                    .get(&id)
                    .map(|s| s.last_height)
                    .unwrap_or(10);
                model.scroll_up(height);
            }
            cmds.extend(scrolled_up(model));
            return cmds;
        }
        KeyCode::PageDown => {
            if key.modifiers.contains(KeyModifiers::SHIFT) {
                model.scroll_bottom();
            } else {
                let id = model.active_window_id();
                let height = model
                    .ui
                    .window_state
                    .get(&id)
                    .map(|s| s.last_height)
                    .unwrap_or(10);
                model.scroll_down(height);
            }
            return cmds;
        }
        KeyCode::Home if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.scroll_top();
            cmds.extend(scrolled_up(model));
            return cmds;
        }
        KeyCode::End if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.scroll_bottom();
            return cmds;
        }
        _ => {}
    }

    let event = Event::Key(key);
    let outcome = model.ui.input_state.handle_event(&event);

    if key.code != KeyCode::Enter {
        model.ui.input_blocked_indices.clear();
    }

    if matches!(outcome, Outcome::Changed) {
        if model.ui.completion.active {
            model.ui.completion.active = false;
        }

        let input = get_text_string(&model.ui.input_state);
        if input.starts_with('/') && model.ui.input_mode == InputMode::SingleLine {
            let candidates = completion::complete_command_arguments(&input, model);

            if model.ui.command_menu.is_none() {
                let widget_cmds: Vec<_> = commands::COMMANDS
                    .iter()
                    .map(|c| c.to_widget_command())
                    .collect();
                model.ui.command_menu = Some(crate::widgets::CommandMenuState::new(widget_cmds));
            }

            if let Some(state) = &mut model.ui.command_menu {
                state.set_filter(input.clone());

                if !candidates.is_empty() {
                    let dynamic_cmds = candidates
                        .into_iter()
                        .map(|(val, desc)| crate::widgets::Command::new(val, desc).dynamic(true))
                        .collect();
                    state.set_dynamic_commands(dynamic_cmds);
                } else {
                    state.set_dynamic_commands(vec![]);
                }
            }
        } else {
            model.ui.command_menu = None;
        }

        cmds.extend(update_typing_status(model));
    }

    cmds
}

fn apply_completion(model: &mut Model) {
    let replacement = completion::get_replacement(
        &model.ui.completion.original_input,
        &model.ui.completion.candidates[model.ui.completion.index],
    );
    model.ui.input_state.set_value(replacement);
    set_cursor_to_end(&mut model.ui.input_state);
}

fn history_up(model: &mut Model) {
    if model.ui.input_history.is_empty() {
        return;
    }
    if model.ui.history_index.is_none() {
        model.ui.saved_input_before_history = get_text_string(&model.ui.input_state);
        model.ui.history_index = Some(model.ui.input_history.len() - 1);
    } else if let Some(i) = model.ui.history_index
        && i > 0
    {
        model.ui.history_index = Some(i - 1);
    }
    if let Some(i) = model.ui.history_index {
        let val = model.ui.input_history[i].clone();
        model.ui.input_state.set_value(val);
        set_cursor_to_end(&mut model.ui.input_state);
    }
}

fn history_down(model: &mut Model) {
    if let Some(i) = model.ui.history_index {
        if i + 1 < model.ui.input_history.len() {
            let next = i + 1;
            model.ui.history_index = Some(next);
            let val = model.ui.input_history[next].clone();
            model.ui.input_state.set_value(val);
        } else {
            model.ui.history_index = None;
            model
                .ui
                .input_state
                .set_value(model.ui.saved_input_before_history.clone());
        }
        set_cursor_to_end(&mut model.ui.input_state);
    }
}

pub fn handle_enter(model: &mut Model, input_line: &str) -> Vec<Cmd> {
    // We handle /me here and not as a command, because commands lose the spaces
    // in the text.
    if let Some(action) = input_line.strip_prefix("/me ") {
        send_line(model, "/me ", action, MessageType::Action)
    } else if input_line.starts_with('/') {
        handle_command(model, input_line)
    } else {
        send_line(model, "", input_line, MessageType::Normal)
    }
}

/// Sends a line typed in the active window, split into parts that Tox accepts.
/// If the line has blocked strings, put it back in the input after `prefix`.
pub fn send_line(
    model: &mut Model,
    prefix: &str,
    input_line: &str,
    message_type: MessageType,
) -> Vec<Cmd> {
    if refuse_blocked(model, prefix, input_line) {
        return vec![];
    }

    let window_id = model.active_window_id();
    if !matches!(
        window_id,
        WindowId::Friend(_) | WindowId::Group(_) | WindowId::Conference(_)
    ) {
        model.add_console_message(ConsoleMessageType::Info, format!("> {}", input_line));
        model.add_console_message(
            ConsoleMessageType::Info,
            "Unknown command. Type /help for help.".to_owned(),
        );
        return vec![];
    }
    send_text(model, window_id, input_line, message_type)
}

/// Returns true if `text` has blocked strings. Then it puts the text back in the
/// input after `prefix`, with the blocked strings marked.
pub fn refuse_blocked(model: &mut Model, prefix: &str, text: &str) -> bool {
    let shift = prefix.chars().count();
    let blocked_indices: Vec<_> = blocked_ranges(&model.config, text)
        .into_iter()
        .map(|(start, end)| (shift + start, shift + end))
        .collect();
    if blocked_indices.is_empty() {
        return false;
    }
    model.ui.input_state.set_value(format!("{prefix}{text}"));
    set_cursor_to_end(&mut model.ui.input_state);
    model.ui.input_blocked_indices = blocked_indices;
    model.add_console_message(
        ConsoleMessageType::Error,
        "Message contains blocked strings and was not sent.".to_owned(),
    );
    true
}

pub fn handle_command(model: &mut Model, cmd: &str) -> Vec<Cmd> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return vec![];
    }
    let cmd_name = parts[0].trim_start_matches('/');
    for c in commands::COMMANDS.iter() {
        if c.name == cmd_name {
            return (c.exec)(model, &parts[1..]);
        }
    }
    model.add_console_message(
        ConsoleMessageType::Error,
        format!("Unknown command: /{}", cmd_name),
    );
    vec![]
}

fn update_typing_status(model: &mut Model) -> Vec<Cmd> {
    let WindowId::Friend(pk) = model.active_window_id() else {
        return vec![];
    };
    model.ui.last_typing_activity = Some(model.time_provider.now());
    if model.ui.typing_to == Some(pk) || !model.domain.friends.contains_key(&pk) {
        return vec![];
    }
    let mut cmds = stop_typing(model);
    model.ui.typing_to = Some(pk);
    cmds.push(Cmd::Tox(ToxAction::SetTyping(pk, true)));
    cmds
}

fn stop_typing(model: &mut Model) -> Vec<Cmd> {
    model
        .ui
        .typing_to
        .take()
        .map(|pk| Cmd::Tox(ToxAction::SetTyping(pk, false)))
        .into_iter()
        .collect()
}

pub fn set_emojis_hidden(model: &mut Model, emojis: &[&str], hidden: bool) -> Vec<Cmd> {
    for config in [&mut model.config, &mut model.saved_config] {
        config
            .hidden_emojis
            .retain(|e| !emojis.contains(&e.as_str()));
        if hidden {
            config
                .hidden_emojis
                .extend(emojis.iter().map(|e| e.to_string()));
        }
    }
    vec![Cmd::IO(IOAction::SaveConfig(model.saved_config.clone()))]
}
