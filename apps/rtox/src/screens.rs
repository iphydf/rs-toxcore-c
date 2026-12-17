use blinc_layout::widgets::text_input::{
    SharedTextInputData, TextInputData, text_input_data_with_placeholder,
};
use std::collections::HashMap;
use std::path::PathBuf;
use tox_client::config::Config;
use tox_client::model::{ToxLogItem, WindowId};
use tox_client::msg::{Cmd, ToxAction};
use tox_client::sync::{avatars, calls, linked, set_device};
use tox_client::update::{
    accept_file, accept_pending, add_friend, blocked_ranges, cancel_transfer, reject_pending,
    send_file, send_text, set_name, set_status_message, settings_changed,
};
use tox_client::utils::{encode_hex, parse_hex, parse_id};
use tox_client::view::View;
use toxcore::types::{ConferenceId, FileId, GroupChatId, MessageType, PublicKey};

/// The model of rTox: the client and the screens of rTox.
pub type Model = tox_client::model::Model<Screens>;

/// A screen of rTox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// The list of chats.
    Chats,
    /// A chat.
    Chat(WindowId),
    /// The form that adds a friend.
    AddFriend,
    /// The friend requests and chat invites.
    Requests,
    /// The Tox ID of the profile.
    Profile,
    /// The forms that create or join a group or conference.
    NewChat,
    /// The members of a group or conference.
    Info(WindowId),
    /// The settings of the profile.
    Settings,
    /// The devices of the account.
    Devices,
}

/// A setting that is on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle {
    Udp,
    Ipv6,
    LocalDiscovery,
}

impl Toggle {
    /// Returns the value of the setting in `config`.
    pub fn get(self, config: &Config) -> bool {
        match self {
            Toggle::Udp => config.udp_enabled,
            Toggle::Ipv6 => config.ipv6_enabled,
            Toggle::LocalDiscovery => config.local_discovery_enabled,
        }
    }

    fn set(self, config: &mut Config, value: bool) {
        match self {
            Toggle::Udp => config.udp_enabled = value,
            Toggle::Ipv6 => config.ipv6_enabled = value,
            Toggle::LocalDiscovery => config.local_discovery_enabled = value,
        }
    }
}

/// An action of the user on the screens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Shows a screen.
    Show(Screen),
    /// Sends the draft to the chat on screen.
    Send,
    /// Adds the friend in the add friend form.
    AddFriend,
    /// Accepts the request or invite at an index of the pending items.
    Accept(usize),
    /// Declines the request or invite at an index of the pending items.
    Decline(usize),
    /// Creates a group with the name in the new chat form.
    CreateGroup,
    /// Creates a conference.
    CreateConference,
    /// Joins the group with the chat ID in the new chat form.
    JoinGroup,
    /// Invites a friend to the chat on the info screen.
    Invite(PublicKey),
    /// Leaves the chat on the info screen.
    Leave,
    /// Sends a file to the friend on screen.
    SendFile(PathBuf),
    /// Accepts a file that a friend offers.
    AcceptFile(PublicKey, FileId),
    /// Stops a file transfer, or declines an offer.
    CancelFile(PublicKey, FileId),
    /// Saves the name and status message on the profile screen.
    SaveProfile,
    /// Turns a setting on or off.
    Toggle(Toggle),
    /// Links this profile to the account in the link form.
    Link,
    /// Shows a new link for a device that joins this account.
    Pair,
    /// Stops a device from syncing this account.
    RemoveDevice(PublicKey),
    /// Makes the picture at the path the avatar of the account.
    SetAvatar(PathBuf),
    /// Shows a problem from the screens, e.g. a bad picture.
    Notice(String),
    /// Answers the call from the friend. Without one, we call the friend. With
    /// `video`, our camera films.
    Call { friend: PublicKey, video: bool },
    /// Turns our camera on or off.
    Film(bool),
    /// Shows the chat during a video call. False shows the video again.
    ChatInCall(bool),
    /// Hangs up on the friend. A ringing call is declined.
    HangUp(PublicKey),
    /// Turns the microphone off or on.
    Mute(bool),
    /// Plays the call on the speaker instead of the earpiece, or back.
    Speaker(bool),
}

/// The screens of rTox.
pub struct Screens {
    pub screen: Screen,
    /// The message that the user types.
    pub draft: SharedTextInputData,
    /// The Tox ID in the add friend form.
    pub friend_id: SharedTextInputData,
    /// The message of the friend request in the add friend form.
    pub request: SharedTextInputData,
    /// The name of a new group.
    pub group_name: SharedTextInputData,
    /// The chat ID of a group to join.
    pub chat_id: SharedTextInputData,
    /// The password of a group to join. Open groups have none.
    pub password: SharedTextInputData,
    /// The name on the profile screen.
    pub name: SharedTextInputData,
    /// The status message on the profile screen.
    pub status: SharedTextInputData,
    /// The link from the home in the link form.
    pub link: SharedTextInputData,
    /// The newest link for a device that joins this account.
    pub pair_link: Option<String>,
    /// The result of the last action of the user, e.g. a blocked message.
    pub notice: Option<String>,
    /// True if the call plays on the speaker instead of the earpiece.
    pub speaker: bool,
    /// True if a video call shows the chat instead.
    pub chat_in_call: bool,
    unread: HashMap<WindowId, usize>,
}

impl Default for Screens {
    fn default() -> Self {
        Self {
            screen: Screen::Chats,
            draft: text_input_data_with_placeholder("Message"),
            friend_id: text_input_data_with_placeholder("Tox ID"),
            request: text_input_data_with_placeholder("Hello"),
            group_name: text_input_data_with_placeholder("Group"),
            chat_id: text_input_data_with_placeholder("Chat ID"),
            password: text_input_data_with_placeholder("Password"),
            name: text_input_data_with_placeholder("Name"),
            status: text_input_data_with_placeholder("Status message"),
            link: text_input_data_with_placeholder("Link"),
            pair_link: None,
            notice: None,
            speaker: false,
            chat_in_call: false,
            unread: HashMap::new(),
        }
    }
}

impl Screens {
    /// Returns the chat on screen.
    pub fn chat(&self) -> Option<WindowId> {
        match self.screen {
            Screen::Chat(chat) => Some(chat),
            Screen::Chats
            | Screen::AddFriend
            | Screen::Requests
            | Screen::Profile
            | Screen::NewChat
            | Screen::Info(_)
            | Screen::Settings
            | Screen::Devices => None,
        }
    }
}

// rTox builds the screens again after every message. It needs no notice of
// single changes.
impl View for Screens {
    fn active_window(&self) -> Option<WindowId> {
        self.chat()
    }

    fn unread(&mut self, window: WindowId) {
        *self.unread.entry(window).or_default() += 1;
    }

    fn read(&mut self, window: WindowId) {
        self.unread.remove(&window);
    }

    fn unread_count(&self, window: WindowId) -> usize {
        self.unread.get(&window).copied().unwrap_or(0)
    }

    fn set_unread(&mut self, window: WindowId, count: usize) {
        if count == 0 {
            self.unread.remove(&window);
        } else {
            self.unread.insert(window, count);
        }
    }

    fn changed(&mut self, _window: WindowId) {}

    fn redraw(&mut self, _window: WindowId) {}

    fn changed_message(&mut self, _window: WindowId, _index: usize) {}

    fn list_changed(&mut self) {}

    fn open_window(&mut self, _window: WindowId) {}

    fn retain_windows(&mut self, keep: &mut dyn FnMut(&WindowId) -> bool) {
        if self.chat().is_some_and(|chat| !keep(&chat)) {
            self.screen = Screen::Chats;
        }
    }

    fn forget(&mut self, window: WindowId) {
        self.unread.remove(&window);
        if self.chat() == Some(window) {
            self.screen = Screen::Chats;
        }
    }

    fn focus(&mut self, window: WindowId) -> bool {
        self.screen = Screen::Chat(window);
        self.read(window);
        true
    }

    fn show(&mut self, window: WindowId) -> bool {
        self.focus(window)
    }

    fn reset(&mut self) {
        self.screen = Screen::Chats;
        self.unread.clear();
    }

    // rTox doesn't show the Tox logs.
    fn logs_paused(&self) -> bool {
        true
    }

    fn logged(&mut self, _item: &ToxLogItem) {}
}

/// Handles an action of the user.
pub fn handle_input(model: &mut Model, input: Input) -> Vec<Cmd> {
    model.ui.notice = None;
    match input {
        Input::Show(Screen::Chat(window)) => {
            // Make the conversation of a new friend.
            if let WindowId::Friend(pk) = window {
                model.ensure_friend_window(pk);
            }
            model.focus(window);
            Vec::new()
        }
        Input::Show(Screen::Profile) => {
            set(&model.ui.name, &model.domain.self_name);
            set(&model.ui.status, &model.domain.self_status_message);
            model.ui.screen = Screen::Profile;
            Vec::new()
        }
        Input::Show(screen) => {
            model.ui.screen = screen;
            Vec::new()
        }
        Input::Send => send_draft(model),
        Input::AddFriend => add_from_form(model),
        Input::Accept(index) => accept_pending(model, index, None).unwrap_or_default(),
        Input::Decline(index) => reject_pending(model, index).unwrap_or_default(),
        Input::CreateGroup => {
            let name = match value(&model.ui.group_name) {
                name if name.is_empty() => "Group".to_owned(),
                name => name,
            };
            clear(&model.ui.group_name);
            model.ui.screen = Screen::Chats;
            vec![Cmd::Tox(ToxAction::CreateGroup(name))]
        }
        Input::CreateConference => {
            model.ui.screen = Screen::Chats;
            vec![Cmd::Tox(ToxAction::CreateConference)]
        }
        Input::JoinGroup => join_from_form(model),
        Input::Invite(friend) => match model.ui.screen {
            Screen::Info(WindowId::Group(chat)) => {
                vec![Cmd::Tox(ToxAction::InviteFriendToGroup(chat, friend))]
            }
            Screen::Info(WindowId::Conference(chat)) => {
                vec![Cmd::Tox(ToxAction::InviteFriendToConference(chat, friend))]
            }
            Screen::Info(_)
            | Screen::Chats
            | Screen::Chat(_)
            | Screen::AddFriend
            | Screen::Requests
            | Screen::Profile
            | Screen::NewChat
            | Screen::Settings
            | Screen::Devices => Vec::new(),
        },
        Input::Leave => match model.ui.screen {
            Screen::Info(window) => {
                model.ui.screen = Screen::Chats;
                model.close_window(window)
            }
            Screen::Chats
            | Screen::Chat(_)
            | Screen::AddFriend
            | Screen::Requests
            | Screen::Profile
            | Screen::NewChat
            | Screen::Settings
            | Screen::Devices => Vec::new(),
        },
        Input::SendFile(path) => match model.ui.screen {
            Screen::Chat(WindowId::Friend(friend)) => match send_file(model, friend, path, None) {
                Some(action) => vec![Cmd::Tox(action)],
                None => {
                    model.ui.notice = Some("Can't read the file.".to_owned());
                    Vec::new()
                }
            },
            Screen::Chat(_)
            | Screen::Chats
            | Screen::AddFriend
            | Screen::Requests
            | Screen::Profile
            | Screen::NewChat
            | Screen::Info(_)
            | Screen::Settings
            | Screen::Devices => Vec::new(),
        },
        Input::AcceptFile(friend, file) => accept_file(model, friend, file),
        Input::CancelFile(friend, file) => cancel_transfer(model, friend, file),
        Input::SaveProfile => {
            let mut cmds = Vec::new();
            let name = value(&model.ui.name);
            if name != model.domain.self_name {
                cmds.extend(set_name(model, name));
            }
            let status = value(&model.ui.status);
            if status != model.domain.self_status_message {
                cmds.extend(set_status_message(model, status));
            }
            model.ui.notice = Some("Saved.".to_owned());
            cmds
        }
        Input::Toggle(toggle) => {
            let old = model.config.clone();
            let value = !toggle.get(&model.config);
            toggle.set(&mut model.config, value);
            toggle.set(&mut model.saved_config, value);
            settings_changed(model, &old)
        }
        Input::Link => match linked::link(model, &value(&model.ui.link)) {
            Ok(cmds) => {
                clear(&model.ui.link);
                cmds
            }
            Err(problem) => {
                model.ui.notice = Some(format!("Can't link: {problem}"));
                Vec::new()
            }
        },
        Input::Pair => {
            model.ui.pair_link = Some(linked::pair_link(model));
            Vec::new()
        }
        Input::RemoveDevice(device) => set_device(model, device, false),
        Input::Notice(notice) => {
            model.ui.notice = Some(notice);
            Vec::new()
        }
        Input::Call { friend, video } => {
            model.ui.speaker = false;
            model.ui.chat_in_call = false;
            calls::take(model, friend, video)
        }
        Input::Film(on) => calls::film(model, on),
        Input::ChatInCall(on) => {
            model.ui.chat_in_call = on;
            Vec::new()
        }
        Input::HangUp(friend) => calls::hang_up(model, friend),
        Input::Mute(muted) => calls::mute(model, muted),
        Input::Speaker(on) => {
            model.ui.speaker = on;
            Vec::new()
        }
        Input::SetAvatar(path) => match avatars::choose(model, path) {
            Ok(cmds) => cmds,
            Err(problem) => {
                model.ui.notice = Some(format!("Can't use the picture: {problem}"));
                Vec::new()
            }
        },
    }
}

/// Returns the trimmed text of `field`.
fn value(field: &SharedTextInputData) -> String {
    field
        .lock()
        .map(|data| data.value.trim().to_owned())
        .unwrap_or_default()
}

/// Puts `text` in `field` in place of what it had.
fn set(field: &SharedTextInputData, text: &str) {
    if let Ok(mut data) = field.lock() {
        empty(&mut data);
        data.insert(text);
    }
}

fn clear(field: &SharedTextInputData) {
    if let Ok(mut data) = field.lock() {
        empty(&mut data);
    }
}

fn empty(data: &mut TextInputData) {
    data.select_all();
    data.delete_selection();
}

fn send_draft(model: &mut Model) -> Vec<Cmd> {
    let Some(chat) = model.ui.chat() else {
        return Vec::new();
    };
    let text = value(&model.ui.draft);
    if text.is_empty() {
        return Vec::new();
    }
    if !blocked_ranges(&model.config, &text).is_empty() {
        model.ui.notice = Some("The message has blocked words and wasn't sent.".to_owned());
        return Vec::new();
    }
    clear(&model.ui.draft);
    send_text(model, chat, &text, MessageType::Normal)
}

fn join_from_form(model: &mut Model) -> Vec<Cmd> {
    let chat_id = match parse_id(&value(&model.ui.chat_id), "a group's chat ID") {
        Ok(id) => GroupChatId(id),
        Err(problem) => {
            model.ui.notice = Some(format!("Not a chat ID: {problem}"));
            return Vec::new();
        }
    };
    let password = Some(value(&model.ui.password)).filter(|password| !password.is_empty());
    clear(&model.ui.chat_id);
    clear(&model.ui.password);
    model.ui.screen = Screen::Chats;
    vec![Cmd::Tox(ToxAction::JoinGroup(chat_id, password))]
}

fn add_from_form(model: &mut Model) -> Vec<Cmd> {
    let id = value(&model.ui.friend_id);
    let request = match value(&model.ui.request) {
        request if request.is_empty() => "Hello".to_owned(),
        request => request,
    };
    match add_friend(&id, request) {
        Ok(action) => {
            clear(&model.ui.friend_id);
            clear(&model.ui.request);
            model.ui.screen = Screen::Chats;
            vec![Cmd::Tox(action)]
        }
        Err(problem) => {
            model.ui.notice = Some(format!("Not a Tox ID: {problem}"));
            Vec::new()
        }
    }
}

/// Returns the key of `window` for the system, e.g. in a notification.
pub fn chat_key(window: WindowId) -> Option<String> {
    match window {
        WindowId::Friend(pk) => Some(format!("friend:{}", encode_hex(&pk.0))),
        WindowId::Group(chat) => Some(format!("group:{}", encode_hex(&chat.0))),
        WindowId::Conference(chat) => Some(format!("conference:{}", encode_hex(&chat.0))),
        WindowId::Console | WindowId::Logs | WindowId::Files => None,
    }
}

/// Returns the chat with `key`, the key that `chat_key` made.
pub fn parse_chat_key(key: &str) -> Option<WindowId> {
    let (kind, id) = key.split_once(':')?;
    let id = parse_hex(id)?;
    match kind {
        "friend" => Some(WindowId::Friend(PublicKey(id))),
        "group" => Some(WindowId::Group(GroupChatId(id))),
        "conference" => Some(WindowId::Conference(ConferenceId(id))),
        _ => None,
    }
}
