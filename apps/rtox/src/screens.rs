use blinc_layout::selector::ScrollRef;
use blinc_layout::widgets::scroll::SharedScrollPhysics;
use blinc_layout::widgets::text_input::{
    SharedTextInputData, TextInputData, text_input_data, text_input_data_with_placeholder,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tox_client::config::Config;
use tox_client::model::{InternalMessageId, Message, MessageContent, ToxLogItem, WindowId};
use tox_client::msg::{Cmd, ToxAction};
use tox_client::quote::{quoted, unquoted};
use tox_client::sync::mute;
use tox_client::sync::setting::Mute;
use tox_client::sync::{avatars, calls, linked, set_device};
use tox_client::update::{
    accept_file, accept_pending, add_friend, blocked_ranges, cancel_transfer, reject_pending,
    send_file, send_text, set_name, set_nickname, set_status, set_status_message, settings_changed,
    typed,
};
use tox_client::utils::{encode_hex, parse_hex, parse_id};
use tox_client::view::View;
use toxcore::tox::UserStatus;
use toxcore::types::{
    ConferenceId, FileId, GROUP_MAX_TOPIC_LENGTH, GroupChatId, MessageType, PublicKey,
};

/// The model of rTox: the client and the screens of rTox.
pub type Model = tox_client::model::Model<Screens>;

/// A screen of rTox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// The chat list. Friend requests and chat invites show at the top.
    Chats,
    /// A chat.
    Chat(WindowId),
    /// Forms to add a friend and to create or join a group.
    Add,
    /// The name, Tox ID and devices of the profile.
    Profile,
    /// About a friend or group, e.g. the members of a group.
    Info(WindowId),
    /// The settings of the profile.
    Settings,
}

impl Screen {
    /// Returns the screen that Back goes to from this one. The chat list has
    /// none: Back leaves rTox there.
    pub fn parent(self) -> Option<Self> {
        match self {
            Screen::Chats => None,
            Screen::Chat(_) | Screen::Add | Screen::Profile | Screen::Settings => {
                Some(Screen::Chats)
            }
            Screen::Info(chat) => Some(Screen::Chat(chat)),
        }
    }
}

/// A question over the screen. The user answers or dismisses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    /// Asks before removing a friend.
    RemoveFriend(PublicKey),
    /// Asks how long to mute a chat.
    Mute(WindowId),
}

/// A finger or button down on a message.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Press {
    pub message: InternalMessageId,
    pub at: Instant,
    /// The scroll position of the chat. A drag scrolls it.
    pub scroll: f32,
}

/// Minimum press duration for opening a message menu.
const LONG_PRESS: Duration = Duration::from_millis(500);

/// The message that the draft answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The chat of the message.
    pub chat: WindowId,
    /// The author of the message.
    pub name: String,
    /// The text of the message, minus quoted lines.
    pub text: String,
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
    /// Opens or closes the menu.
    Menu(bool),
    /// Opens the menu of a message in the chat on screen, or closes it.
    MessageMenu(Option<InternalMessageId>),
    /// Pressed a message.
    Press(InternalMessageId),
    /// The finger or button went up on a message. After a long press, the
    /// menu of the message opens.
    Release(InternalMessageId),
    /// Answers a message in the chat on screen. The draft quotes it.
    Reply(InternalMessageId),
    /// Sends the draft without the quote.
    CancelReply,
    /// Asks the user a question.
    Ask(Dialog),
    /// Closes the dialog without an answer.
    Dismiss,
    /// Removes a friend and the chat history.
    RemoveFriend(PublicKey),
    /// The draft changed.
    Typed,
    /// A field of a form changed. Its buttons may be enabled now.
    Edited,
    /// Mutes a chat for a number of milliseconds. None mutes the chat until
    /// the user unmutes the chat.
    MuteFor(WindowId, Option<u64>),
    /// Lets a chat notify again.
    Unmute(WindowId),
    /// Sets whether a muted group still notifies when someone writes our name.
    MuteMentions(WindowId, bool),
    /// Sets whether the group that the mute dialog mutes still notifies when
    /// someone writes our name.
    Mentions(bool),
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
    /// Saves the nickname on the info screen of a friend.
    SaveNickname(PublicKey),
    /// Sets the topic of a group to the topic on the info screen.
    SetTopic(GroupChatId),
    /// Tells friends whether we're away or busy.
    Status(UserStatus),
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
    /// True if the menu is open.
    pub menu: bool,
    /// The message with an open menu.
    pub message_menu: Option<InternalMessageId>,
    /// The press on a message, while the finger is down. It must outlive the
    /// screen, which is built again on each change.
    pub press: Option<Press>,
    /// The message that the draft answers.
    pub reply: Option<Reply>,
    /// The question on screen.
    pub dialog: Option<Dialog>,
    /// Whether the group that the mute dialog mutes still notifies when
    /// someone writes our name.
    pub mute_mentions: bool,
    /// The messages of the chat on screen.
    pub messages: ScrollRef,
    /// The page on screen and its scroll position. Another page starts at the
    /// top.
    pub page_scroll: Mutex<Option<(Screen, SharedScrollPhysics)>>,
    /// The last chat on screen and its newest message. A new message scrolls
    /// to the bottom if the screen was there.
    pub shown: Mutex<Option<(WindowId, Option<InternalMessageId>)>>,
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
    /// The nickname on the info screen of a friend.
    pub nickname: SharedTextInputData,
    /// The topic on the info screen of a group.
    pub topic: SharedTextInputData,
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
            menu: false,
            message_menu: None,
            press: None,
            reply: None,
            dialog: None,
            mute_mentions: true,
            messages: ScrollRef::new(),
            page_scroll: Mutex::new(None),
            shown: Mutex::new(None),
            draft: text_input_data_with_placeholder("Message"),
            friend_id: text_input_data(),
            request: text_input_data_with_placeholder("Hello"),
            group_name: text_input_data(),
            chat_id: text_input_data(),
            password: text_input_data(),
            name: text_input_data(),
            status: text_input_data(),
            nickname: text_input_data(),
            topic: text_input_data(),
            link: text_input_data_with_placeholder("tox:…?pair=…"),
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
            Screen::Chats | Screen::Add | Screen::Profile | Screen::Info(_) | Screen::Settings => {
                None
            }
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

/// Returns the input for Back on the screen of `model`. Back closes the menu
/// if it's open. Otherwise it goes to the parent screen. Returns None on the
/// chat list: Back leaves rTox there.
pub fn back(model: &Model) -> Option<Input> {
    if model.ui.dialog.is_some() {
        return Some(Input::Dismiss);
    }
    if model.ui.message_menu.is_some() {
        return Some(Input::MessageMenu(None));
    }
    if model.ui.menu {
        return Some(Input::Menu(false));
    }
    model.ui.screen.parent().map(Input::Show)
}

/// Handles an action of the user.
pub fn handle_input(model: &mut Model, input: Input) -> Vec<Cmd> {
    // The notice stays while the user types. It may say why a message failed.
    if input != Input::Typed && input != Input::Edited {
        model.ui.notice = None;
    }
    if let Input::Show(screen) = input {
        model.ui.menu = false;
        model.ui.message_menu = None;
        model.ui.dialog = None;
        // Drop the reply when the user leaves the chat.
        let chat = match screen {
            Screen::Chat(chat) | Screen::Info(chat) => Some(chat),
            Screen::Chats | Screen::Add | Screen::Profile | Screen::Settings => None,
        };
        if model
            .ui
            .reply
            .as_ref()
            .is_some_and(|reply| Some(reply.chat) != chat)
        {
            model.ui.reply = None;
        }
    }
    match input {
        Input::Menu(open) => {
            model.ui.menu = open;
            Vec::new()
        }
        Input::MessageMenu(message) => {
            model.ui.message_menu = message;
            Vec::new()
        }
        Input::Press(message) => {
            model.ui.press = Some(Press {
                message,
                at: model.time_provider.now(),
                scroll: model.ui.messages.scroll_y(),
            });
            Vec::new()
        }
        Input::Release(message) => {
            let now = model.time_provider.now();
            let scroll = model.ui.messages.scroll_y();
            if model.ui.press.take().is_some_and(|press| {
                press.message == message
                    && now.duration_since(press.at) >= LONG_PRESS
                    && (scroll - press.scroll).abs() < 1.0
            }) {
                model.ui.message_menu = Some(message);
            }
            Vec::new()
        }
        Input::Reply(message) => {
            model.ui.message_menu = None;
            model.ui.reply = reply_to(model, message);
            Vec::new()
        }
        Input::CancelReply => {
            model.ui.reply = None;
            Vec::new()
        }
        Input::Ask(dialog) => {
            model.ui.dialog = Some(dialog);
            model.ui.mute_mentions = true;
            Vec::new()
        }
        Input::Dismiss => {
            model.ui.dialog = None;
            Vec::new()
        }
        Input::RemoveFriend(friend) => {
            model.ui.dialog = None;
            model.ui.screen = Screen::Chats;
            model.remove_friend(friend)
        }
        Input::Typed => {
            let typing = !value(&model.ui.draft).is_empty();
            typed(model, typing)
        }
        Input::Edited => Vec::new(),
        Input::MuteFor(window, duration) => {
            model.ui.dialog = None;
            let until = duration.map(|duration| now_ms(model).saturating_add(duration));
            let mentions = is_group(window) && model.ui.mute_mentions;
            mute::set(model, window, Some(Mute { until, mentions }))
        }
        Input::Unmute(window) => mute::set(model, window, None),
        Input::MuteMentions(window, mentions) => mute::set_mentions(model, window, mentions),
        Input::Mentions(mentions) => {
            model.ui.mute_mentions = mentions;
            Vec::new()
        }
        Input::Status(status) => set_status(model, status),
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
        Input::Show(Screen::Info(WindowId::Friend(friend))) => {
            let nickname = model.config.nicknames.get(&friend);
            set(&model.ui.nickname, nickname.map_or("", String::as_str));
            if let Ok(mut data) = model.ui.nickname.lock() {
                data.placeholder = model.friend_own_name(&friend);
            }
            model.ui.screen = Screen::Info(WindowId::Friend(friend));
            Vec::new()
        }
        Input::Show(Screen::Info(WindowId::Group(group))) => {
            let conv = model.domain.conversations.get(&WindowId::Group(group));
            let topic = conv.and_then(|conv| conv.topic.as_deref());
            set(&model.ui.topic, topic.unwrap_or_default());
            model.ui.screen = Screen::Info(WindowId::Group(group));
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
            let name = value(&model.ui.group_name);
            if name.is_empty() {
                return Vec::new();
            }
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
            | Screen::Add
            | Screen::Profile
            | Screen::Settings => Vec::new(),
        },
        Input::Leave => match model.ui.screen {
            Screen::Info(window) => {
                model.ui.screen = Screen::Chats;
                model.close_window(window)
            }
            Screen::Chats | Screen::Chat(_) | Screen::Add | Screen::Profile | Screen::Settings => {
                Vec::new()
            }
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
            | Screen::Add
            | Screen::Profile
            | Screen::Info(_)
            | Screen::Settings => Vec::new(),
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
        Input::SaveNickname(friend) => {
            let nickname = value(&model.ui.nickname);
            set_nickname(model, friend, nickname)
        }
        Input::SetTopic(group) => {
            let topic = value(&model.ui.topic);
            if topic.len() > GROUP_MAX_TOPIC_LENGTH {
                model.ui.notice = Some("The topic is too long.".to_owned());
                return Vec::new();
            }
            vec![Cmd::Tox(ToxAction::SetGroupTopic(group, topic))]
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

/// Returns the time in ms since the Unix epoch.
pub fn now_ms(model: &Model) -> u64 {
    u64::try_from(model.time_provider.now_local().timestamp_millis()).unwrap_or(0)
}

/// Returns true for a group or conference, where people can write our name.
pub fn is_group(window: WindowId) -> bool {
    match window {
        WindowId::Group(_) | WindowId::Conference(_) => true,
        WindowId::Friend(_) | WindowId::Console | WindowId::Logs | WindowId::Files => false,
    }
}

/// Returns the name to show for the author of `msg` in `chat`.
pub fn author(model: &Model, chat: WindowId, msg: &Message) -> String {
    match chat {
        _ if msg.is_self => "You".to_owned(),
        WindowId::Friend(friend) if !msg.is_system() => model.friend_name(&friend),
        WindowId::Friend(_)
        | WindowId::Group(_)
        | WindowId::Conference(_)
        | WindowId::Console
        | WindowId::Logs
        | WindowId::Files => msg.sender.clone(),
    }
}

/// Returns the trimmed text of `field`.
pub fn value(field: &SharedTextInputData) -> String {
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
    let text = match model.ui.reply.take() {
        Some(reply) => format!("{}\n{text}", quoted(&reply.text)),
        None => text,
    };
    send_text(model, chat, &text, MessageType::Normal)
}

/// Returns the reply to `message` in the chat on screen. Returns None if there
/// is no such message, or nothing in it to quote.
fn reply_to(model: &Model, message: InternalMessageId) -> Option<Reply> {
    let chat = model.ui.chat()?;
    let msg = model
        .domain
        .conversations
        .get(&chat)?
        .messages
        .iter()
        .find(|msg| msg.internal_id == message)?;
    let text = match &msg.content {
        MessageContent::Text(text) => unquoted(text),
        MessageContent::List(items) => items.join(", "),
        MessageContent::FileTransfer { name, .. } => name.clone(),
    };
    let name = author(model, chat, msg);
    Some(Reply { chat, name, text })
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
