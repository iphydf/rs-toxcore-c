use crate::widgets::{
    ChatLayout, ChatMessage, CommandMenuState, EmojiGridState, EmojiPickerState, InputBoxState,
    MessageListState, QuickSwitcherState, SidebarItem,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;
use tox_client::config::Config;
use tox_client::model::{
    ConferenceReconcileInfo, ConsoleMessageType, DomainState, FriendInfo, GroupReconcileInfo,
    ToxLogItem, ToxSelfInfo, WindowId, initialize_model, load_history, open_account, vectorize_map,
};
use tox_client::view::View;
use toxcore::types::{LogLevel, PublicKey};

/// The model of toxxi: the client and toxxi's windows.
pub type Model = tox_client::model::Model<UiState>;

#[derive(Clone, Serialize, Deserialize, Default, Debug, PartialEq)]
pub struct LogFilters {
    pub levels: Vec<LogLevel>,
    pub file_pattern: Option<String>,
    pub func_pattern: Option<String>,
    pub msg_pattern: Option<String>,
    pub paused: bool,
}

impl LogFilters {
    pub fn matches(&self, item: &ToxLogItem) -> bool {
        if !self.levels.is_empty() && !self.levels.contains(&item.level) {
            return false;
        }
        if let Some(pattern) = &self.file_pattern
            && !item.file.contains(pattern)
        {
            return false;
        }
        if let Some(pattern) = &self.func_pattern
            && !item.func.contains(pattern)
        {
            return false;
        }
        if let Some(pattern) = &self.msg_pattern
            && !item.message.contains(pattern)
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(default)]
pub struct WindowUiState {
    #[serde(skip, default)]
    pub msg_list_state: MessageListState,
    pub unread_count: usize,
    pub show_peers: bool,
    #[serde(skip, default)]
    pub last_height: usize,
    #[serde(skip)]
    pub cached_messages: Option<Vec<ChatMessage>>,
    #[serde(skip)]
    pub layout: ChatLayout,
    #[serde(skip)]
    #[cfg_attr(tokstyle, tokstyle::bounded("cleared at each render"))]
    pub dirty_indices: HashSet<usize>,
}

impl Default for WindowUiState {
    fn default() -> Self {
        Self {
            msg_list_state: MessageListState::default(),
            unread_count: 0,
            show_peers: true,
            last_height: 0,
            cached_messages: None,
            layout: ChatLayout::default(),
            dirty_indices: HashSet::new(),
        }
    }
}

impl WindowUiState {
    pub fn invalidate_layout(&mut self) {
        self.layout.invalidate();
    }

    pub fn invalidate_full_cache(&mut self) {
        self.cached_messages = None;
        self.dirty_indices.clear();
        self.layout.invalidate();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum InputMode {
    #[default]
    SingleLine,
    MultiLine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiMode {
    #[default]
    Chat,
    Navigation,
}

#[derive(Clone)]
pub struct UiState {
    pub active_window_index: usize,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    pub window_ids: Vec<WindowId>,
    #[cfg_attr(tokstyle, tokstyle::bounded("one per chat"))]
    pub window_state: HashMap<WindowId, WindowUiState>,

    pub input_state: InputBoxState,
    pub input_mode: InputMode,
    pub ui_mode: UiMode,
    pub input_blocked_indices: Vec<(usize, usize)>,
    pub input_history: Vec<String>,
    pub history_index: Option<usize>,
    pub saved_input_before_history: String,

    pub log_filters: LogFilters,
    pub completion: CompletionState,
    pub command_menu: Option<CommandMenuState>,
    pub quick_switcher: Option<QuickSwitcherState>,
    pub emoji_picker: Option<EmojiPickerState>,
    pub qr: Option<String>,
    pub last_typing_activity: Option<Instant>,
    pub typing_to: Option<PublicKey>,
    pub sidebar_cache: Option<Vec<SidebarItem>>,
}

#[derive(Clone)]
pub struct CompletionState {
    pub active: bool,
    pub candidates: Vec<String>,
    pub index: usize,
    pub original_input: String,
    pub emoji_grid_state: EmojiGridState,
}

impl Default for UiState {
    fn default() -> Self {
        Self::new()
    }
}

impl UiState {
    /// Returns the window on screen. toxxi always shows one.
    #[cfg_attr(
        tokstyle,
        expect(
            tokstyle::peer_panic,
            reason = "console window always exists and active_window_index stays in bounds"
        )
    )]
    pub fn window(&self) -> WindowId {
        self.window_ids[self.active_window_index]
    }

    pub fn new() -> Self {
        Self {
            active_window_index: 0,
            window_ids: vec![WindowId::Console],
            window_state: HashMap::new(),
            input_state: InputBoxState::new(),
            input_mode: InputMode::SingleLine,
            ui_mode: UiMode::Chat,
            input_blocked_indices: Vec::new(),
            input_history: Vec::new(),
            history_index: None,
            saved_input_before_history: String::new(),
            log_filters: LogFilters::default(),
            completion: CompletionState {
                active: false,
                candidates: Vec::new(),
                index: 0,
                original_input: String::new(),
                emoji_grid_state: EmojiGridState::default(),
            },
            command_menu: None,
            quick_switcher: None,
            emoji_picker: None,
            qr: None,
            last_typing_activity: None,
            typing_to: None,
            sidebar_cache: None,
        }
    }
}

impl View for UiState {
    fn active_window(&self) -> Option<WindowId> {
        Some(self.window())
    }

    fn unread(&mut self, window: WindowId) {
        self.window_state.entry(window).or_default().unread_count += 1;
    }

    fn read(&mut self, window: WindowId) {
        if let Some(state) = self.window_state.get_mut(&window) {
            state.unread_count = 0;
        }
    }

    fn unread_count(&self, window: WindowId) -> usize {
        self.window_state
            .get(&window)
            .map_or(0, |state| state.unread_count)
    }

    fn set_unread(&mut self, window: WindowId, count: usize) {
        self.window_state.entry(window).or_default().unread_count = count;
    }

    fn changed(&mut self, window: WindowId) {
        if let Some(state) = self.window_state.get_mut(&window) {
            state.invalidate_layout();
        }
    }

    fn redraw(&mut self, window: WindowId) {
        if let Some(state) = self.window_state.get_mut(&window) {
            state.invalidate_full_cache();
        }
    }

    fn changed_message(&mut self, window: WindowId, index: usize) {
        if let Some(state) = self.window_state.get_mut(&window) {
            state.dirty_indices.insert(index);
            state.invalidate_layout();
        }
    }

    fn list_changed(&mut self) {
        self.sidebar_cache = None;
    }

    fn open_window(&mut self, window: WindowId) {
        if !self.window_ids.contains(&window) {
            self.window_ids.push(window);
            self.list_changed();
        }
    }

    fn retain_windows(&mut self, keep: &mut dyn FnMut(&WindowId) -> bool) {
        let active = self.window();
        self.window_ids.retain(|window| keep(window));
        self.active_window_index = self
            .window_ids
            .iter()
            .position(|w| *w == active)
            .unwrap_or_else(|| {
                self.active_window_index
                    .min(self.window_ids.len().saturating_sub(1))
            });
        self.list_changed();
    }

    fn forget(&mut self, window: WindowId) {
        self.window_state.remove(&window);
    }

    fn focus(&mut self, window: WindowId) -> bool {
        let Some(index) = self.window_ids.iter().position(|w| *w == window) else {
            return false;
        };
        self.active_window_index = index;
        self.read(window);
        self.list_changed();
        true
    }

    fn show(&mut self, window: WindowId) -> bool {
        if !self.window_ids.contains(&window) {
            return false;
        }
        self.quick_switcher = None;
        self.focus(window)
    }

    fn reset(&mut self) {
        self.window_ids = vec![WindowId::Console];
        self.active_window_index = 0;
    }

    fn logs_paused(&self) -> bool {
        self.log_filters.paused
    }

    fn logged(&mut self, item: &ToxLogItem) {
        if self.log_filters.matches(item)
            && let Some(state) = self.window_state.get_mut(&WindowId::Logs)
            && state.msg_list_state.scroll > 0
        {
            state.msg_list_state.scroll += 1;
        }
    }
}

/// Moves between the windows of toxxi and scrolls them.
pub trait Windows {
    /// Returns the window on screen.
    fn active_window_id(&self) -> WindowId;

    fn set_active_window(&mut self, index: usize);

    /// Marks the active window as read, because someone acts in it.
    fn read_active(&mut self);

    fn scroll_up(&mut self, amount: usize);

    /// Returns true if the last render showed the oldest line of the window.
    fn at_top(&self, id: WindowId) -> bool;

    fn scroll_down(&mut self, amount: usize);

    fn scroll_top(&mut self);

    fn scroll_bottom(&mut self);
}

impl Windows for Model {
    fn active_window_id(&self) -> WindowId {
        self.ui.window()
    }

    fn set_active_window(&mut self, index: usize) {
        if let Some(&window) = self.ui.window_ids.get(index) {
            self.focus(window);
        }
    }

    fn read_active(&mut self) {
        let id = self.active_window_id();
        self.ui.read(id);
        self.session.unseen.remove(&id);
        self.ui.list_changed();
    }

    fn scroll_up(&mut self, amount: usize) {
        let id = self.active_window_id();
        let state = self.ui.window_state.entry(id).or_default();
        let max_scroll = state
            .msg_list_state
            .total_height
            .saturating_sub(state.last_height);
        state.msg_list_state.scroll = (state.msg_list_state.scroll + amount).min(max_scroll);
    }

    fn at_top(&self, id: WindowId) -> bool {
        self.ui.window_state.get(&id).is_some_and(|state| {
            state.msg_list_state.scroll
                >= state
                    .msg_list_state
                    .total_height
                    .saturating_sub(state.last_height)
        })
    }

    fn scroll_down(&mut self, amount: usize) {
        let id = self.active_window_id();
        let state = self.ui.window_state.entry(id).or_default();
        state.msg_list_state.scroll = state.msg_list_state.scroll.saturating_sub(amount);
    }

    fn scroll_top(&mut self) {
        let id = self.active_window_id();
        let state = self.ui.window_state.entry(id).or_default();
        state.msg_list_state.scroll = state
            .msg_list_state
            .total_height
            .saturating_sub(state.last_height);
    }

    fn scroll_bottom(&mut self) {
        let id = self.active_window_id();
        let state = self.ui.window_state.entry(id).or_default();
        state.msg_list_state.scroll_to_bottom();
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct FullState {
    pub domain: DomainState,
    pub active_window_index: usize,
    pub window_ids: Vec<WindowId>,
    #[serde(with = "vectorize_map")]
    pub window_state: HashMap<WindowId, WindowUiState>,
    pub input_history: Vec<String>,
    pub log_filters: LogFilters,
}

pub fn save_state(config_dir: &Path, model: &Model) -> io::Result<()> {
    let state_path = config_dir.join("state.json");
    let state = FullState {
        domain: model.domain.clone(),
        active_window_index: model.ui.active_window_index,
        window_ids: model.ui.window_ids.clone(),
        window_state: model.ui.window_state.clone(),
        input_history: model.ui.input_history.clone(),
        log_filters: model.ui.log_filters.clone(),
    };
    let data = serde_json::to_string_pretty(&state)?;
    tox_client::utils::write_atomically(&state_path, data.as_bytes())
}

pub fn load_state(config_dir: &Path) -> Result<Option<FullState>, String> {
    let state_path = config_dir.join("state.json");
    if state_path.exists() {
        match fs::read_to_string(&state_path) {
            Ok(data) => match serde_json::from_str::<FullState>(&data) {
                Ok(state) => Ok(Some(state)),
                Err(e) => Err(format!("Failed to parse state file: {}", e)),
            },
            Err(e) => Err(format!("Failed to read state file: {}", e)),
        }
    } else {
        Ok(None)
    }
}

pub fn load_or_initialize(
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
        load_or_initialize_account(
            config_dir,
            self_info,
            friends,
            groups,
            conferences,
            saved_config,
            runtime_config,
        )
    })
}

fn load_or_initialize_account(
    config_dir: &Path,
    self_info: ToxSelfInfo,
    friends: Vec<FriendInfo>,
    groups: Vec<GroupReconcileInfo>,
    conferences: Vec<ConferenceReconcileInfo>,
    saved_config: Config,
    runtime_config: Config,
) -> Model {
    let mut load_error = None;
    match load_state(config_dir) {
        Ok(Some(state)) => {
            if state.domain.tox_id.public_key() == self_info.tox_id.public_key() {
                let mut m = Model::new(state.domain, saved_config, runtime_config, UiState::new());
                m.domain.tox_id = self_info.tox_id;
                m.ui.window_ids = state.window_ids;
                m.ui.window_state = state.window_state;

                m.reconcile(friends, groups, conferences);

                m.set_active_window(state.active_window_index);
                m.ui.input_history = state.input_history;
                m.ui.log_filters = state.log_filters;

                load_history(&mut m, config_dir);
                return m;
            } else {
                load_error = Some(format!(
                    "Tox ID mismatch in state file. Expected {}, found {}",
                    self_info.tox_id, state.domain.tox_id
                ));
            }
        }
        Ok(None) => {}
        Err(e) => {
            load_error = Some(e);
        }
    }

    let mut m = initialize_model(
        self_info,
        friends,
        groups,
        conferences,
        saved_config,
        runtime_config,
        UiState::new(),
    );

    if let Some(err) = load_error {
        m.add_console_message(ConsoleMessageType::Error, err);
    }

    load_history(&mut m, config_dir);
    m
}
