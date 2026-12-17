use crate::avatar::shrink;
use crate::screens::{Input, Model, Screen, Toggle};
use crate::video::{CAMERA, Pictures, Rgba};
use blinc_core::{Brush, Color, CornerRadius, DrawContext, Rect};
use blinc_layout::prelude::*;
use blinc_layout::widgets::text_edit::clipboard_write;
use blinc_layout::widgets::text_input::{SharedTextInputData, text_input};
use blinc_theme::{ColorToken, ThemeState};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tox_client::model::{Conversation, Message, MessageContent, PendingItem, WindowId};
use tox_client::sync::avatars::{friend_avatar, own_avatar};
use tox_client::sync::calls::{OwnCall, can_call, ringing_here};
use tox_client::sync::devices;
use tox_client::utils::{format_size, short_key};
use tox_client::view::View;
use toxcore::tox::Connection;
use toxcore::types::{FileId, PublicKey};

/// Sends the actions of the user to the update loop.
pub type Actions = Arc<dyn Fn(Input) + Send + Sync>;

/// Header height in pixels.
const HEADER: f32 = 56.0;

/// Composer height in pixels. The user types in the composer.
const COMPOSER: f32 = 64.0;

/// The height of the bar of a call. It has a line of text and a row of
/// buttons.
const CALL_BAR: f32 = 88.0;

/// The part of the screen width that our own picture takes in a video call.
const OWN_PICTURE: f32 = 0.3;

/// The usable part of the window in pixels. The system bars and the keyboard
/// cover the rest.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Area {
    pub width: f32,
    pub height: f32,
    /// The height that the status bar covers at the top.
    pub top: f32,
    /// The height that the keyboard or the navigation bar covers at the
    /// bottom.
    pub bottom: f32,
}

impl Area {
    /// Returns a whole window, `width` by `height` pixels.
    pub fn window(width: f32, height: f32) -> Self {
        Self {
            width,
            height,
            top: 0.0,
            bottom: 0.0,
        }
    }
}

/// Builds the screen for `model` in `area`. A video call shows `pictures`.
pub fn screen(model: &Model, tell: &Actions, area: Area, pictures: &Pictures) -> Div {
    let theme = ThemeState::get();
    let width = area.width;
    let video = video_on(model, pictures);
    let bar = call_bar(model, tell, width, video);
    let height = area.height - area.top - area.bottom - if bar.is_some() { CALL_BAR } else { 0.0 };
    let body = if video && !model.ui.chat_in_call {
        video_view(pictures, width, height)
    } else {
        match model.ui.screen {
            Screen::Chats => chat_list(model, tell, width, height),
            Screen::Chat(chat) => chat_screen(model, chat, tell, width, height),
            Screen::AddFriend => add_friend(model, tell, width),
            Screen::Requests => requests(model, tell, width, height),
            Screen::Profile => profile(model, tell, width),
            Screen::NewChat => new_chat(model, tell, width),
            Screen::Info(chat) => info(model, chat, tell, width, height),
            Screen::Settings => settings(model, tell, width),
            Screen::Devices => devices(model, tell, width, height),
        }
    };
    div()
        .w(area.width)
        .h(area.height)
        .bg(theme.color(ColorToken::Background))
        .flex_col()
        .child(div().h(area.top))
        .child(bar.unwrap_or_else(div))
        .child(body)
}

/// Returns true if our call shows video from either side.
fn video_on(model: &Model, pictures: &Pictures) -> bool {
    model.session.call.as_ref().is_some_and(|call| {
        call.connected_at.is_some() && (call.video || pictures.friend().is_some())
    })
}

/// Returns the bar for a call, if there is one. `video` is true if the call
/// shows video.
fn call_bar(model: &Model, tell: &Actions, width: f32, video: bool) -> Option<Div> {
    let (label, buttons) = match &model.session.call {
        Some(call) => {
            let name = model.friend_name(&call.friend);
            (
                call_state(model, call, &name),
                call_buttons(model, call, video),
            )
        }
        None => {
            let (friend, video) = ringing_here(model).into_iter().next()?;
            let name = model.friend_name(&friend);
            let mut buttons = vec![(
                "Answer".to_owned(),
                Input::Call {
                    friend,
                    video: false,
                },
            )];
            if video && CAMERA {
                buttons.push((
                    "Video".to_owned(),
                    Input::Call {
                        friend,
                        video: true,
                    },
                ));
            }
            buttons.push(("Decline".to_owned(), Input::HangUp(friend)));
            let what = if video { " with video" } else { "" };
            (format!("{name} is calling{what}"), buttons)
        }
    };
    let theme = ThemeState::get();
    let mut row = div().flex_row().items_center().gap(2.0);
    for (label, input) in buttons {
        row = row.child(small_button(tell, &label, input));
    }
    Some(
        div()
            .w(width)
            .h(CALL_BAR)
            .flex_col()
            .justify_center()
            .gap(2.0)
            .px(4.0)
            .bg(theme.color(ColorToken::Surface))
            .child(
                text(label)
                    .size(14.0)
                    .color(theme.color(ColorToken::TextPrimary)),
            )
            .child(row),
    )
}

/// Shows the picture of the friend in the whole area. Our own picture goes in
/// a corner.
fn video_view(pictures: &Pictures, width: f32, height: f32) -> Div {
    let pictures = pictures.clone();
    div().w(width).h(height).child(
        canvas(move |ctx: &mut dyn DrawContext, bounds: CanvasBounds| {
            let area = Rect::new(0.0, 0.0, bounds.width, bounds.height);
            ctx.fill_rect(area, CornerRadius::default(), Brush::Solid(Color::BLACK));
            if let Some(friend) = pictures.friend() {
                draw_picture(ctx, &friend, area);
            }
            if let Some(own) = pictures.own() {
                let margin = 8.0;
                let own_width = bounds.width * OWN_PICTURE;
                let corner = Rect::new(
                    bounds.width - own_width - margin,
                    margin,
                    own_width,
                    own_width * own.height as f32 / own.width.max(1) as f32,
                );
                draw_picture(ctx, &own, corner);
            }
        })
        .w(width)
        .h(height),
    )
}

/// Draws `picture` in the middle of `area`, as large as it fits.
fn draw_picture(ctx: &mut dyn DrawContext, picture: &Rgba, area: Rect) {
    let scale = (area.width() / picture.width.max(1) as f32)
        .min(area.height() / picture.height.max(1) as f32);
    let (width, height) = (picture.width as f32 * scale, picture.height as f32 * scale);
    let target = Rect::new(
        area.x() + (area.width() - width) / 2.0,
        area.y() + (area.height() - height) / 2.0,
        width,
        height,
    );
    ctx.draw_rgba_pixels(&picture.pixels, picture.width, picture.height, target);
}

/// Describes the state of our call with `name`.
fn call_state(model: &Model, call: &OwnCall, name: &str) -> String {
    match call.connected_at {
        Some(at) => {
            let now = model.time_provider.now_local().timestamp_millis();
            let seconds = (now - at).max(0) / 1000;
            format!("{name} {}:{:02}", seconds / 60, seconds % 60)
        }
        None if call.outgoing => format!("Calling {name}…"),
        None => format!("Connecting to {name}…"),
    }
}

/// Returns the buttons of our call. `video` is true if the call shows video.
fn call_buttons(model: &Model, call: &OwnCall, video: bool) -> Vec<(String, Input)> {
    let mut buttons = Vec::new();
    if call.connected_at.is_some() {
        let mute = if call.muted { "Unmute" } else { "Mute" };
        buttons.push((mute.to_owned(), Input::Mute(!call.muted)));
        if CAMERA {
            let camera = if call.video { "Camera off" } else { "Camera" };
            buttons.push((camera.to_owned(), Input::Film(!call.video)));
        }
        if video {
            let view = if model.ui.chat_in_call {
                "Video"
            } else {
                "Chat"
            };
            buttons.push((view.to_owned(), Input::ChatInCall(!model.ui.chat_in_call)));
        }
        if cfg!(target_os = "android") {
            let speaker = if model.ui.speaker {
                "Earpiece"
            } else {
                "Speaker"
            };
            buttons.push((speaker.to_owned(), Input::Speaker(!model.ui.speaker)));
        }
    }
    buttons.push(("Hang up".to_owned(), Input::HangUp(call.friend)));
    buttons
}

/// A chat in the list of chats.
pub struct ChatItem<'a> {
    pub window: WindowId,
    pub name: String,
    /// The newest message of the chat.
    pub last: Option<&'a Message>,
}

/// Returns all friends, groups and conferences. Chats with newer messages come
/// first.
pub fn chats(model: &Model) -> Vec<ChatItem<'_>> {
    let last = |window: &WindowId| {
        model
            .domain
            .conversations
            .get(window)
            .and_then(|conv| conv.messages.last())
    };
    let friends = model.domain.friends.keys().map(|pk| {
        let window = WindowId::Friend(*pk);
        ChatItem {
            window,
            name: model.friend_name(pk),
            last: last(&window),
        }
    });
    let chats = model
        .domain
        .conversations
        .iter()
        .filter(|(window, _)| matches!(window, WindowId::Group(_) | WindowId::Conference(_)))
        .map(|(window, conv)| ChatItem {
            window: *window,
            name: conv.name.clone(),
            last: conv.messages.last(),
        });
    let mut items: Vec<_> = friends.chain(chats).collect();
    items.sort_by(|a, b| {
        let newest = |item: &ChatItem| item.last.map(|msg| msg.timestamp);
        newest(b).cmp(&newest(a)).then_with(|| a.name.cmp(&b.name))
    });
    items
}

/// Returns how this profile is connected to the Tox network.
pub fn status(model: &Model) -> &'static str {
    match model.domain.self_connection_status {
        Connection::None => "Connecting…",
        Connection::Tcp | Connection::Udp => "Online",
    }
}

/// Returns what a pending request or invite is about.
pub fn describe(model: &Model, item: &PendingItem) -> String {
    match item {
        PendingItem::FriendRequest { pk, message } => {
            format!("Friend request from {}: {message}", short_key(pk))
        }
        PendingItem::GroupInvite {
            friend, group_name, ..
        } => format!("{} invites you to {group_name}", model.friend_name(friend)),
        PendingItem::ConferenceInvite { friend, .. } => {
            format!("{} invites you to a conference", model.friend_name(friend))
        }
    }
}

fn chat_list(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let theme = ThemeState::get();
    let mut list = div().w(width).flex_col();
    for ChatItem { window, name, last } in chats(model) {
        let unread = model.ui.unread_count(window);
        let last = last.map(summary).unwrap_or_default();
        let tell = tell.clone();
        let mut row = div()
            .w_full()
            .flex_row()
            .justify_between()
            .items_center()
            .px(4.0)
            .py(3.0)
            .cursor_pointer()
            .on_click(move |_| tell(Input::Show(Screen::Chat(window))));
        let picture = match window {
            WindowId::Friend(pk) => friend_avatar(model, pk),
            WindowId::Group(_)
            | WindowId::Conference(_)
            | WindowId::Console
            | WindowId::Logs
            | WindowId::Files => None,
        };
        row = row.child(
            div()
                .flex_row()
                .items_center()
                .gap(3.0)
                .child(avatar_view(picture, &name, 40.0))
                .child(
                    div()
                        .flex_col()
                        .gap(1.0)
                        .child(
                            text(name)
                                .size(16.0)
                                .color(theme.color(ColorToken::TextPrimary)),
                        )
                        .child(
                            text(last)
                                .size(13.0)
                                .color(theme.color(ColorToken::TextSecondary)),
                        ),
                ),
        );
        if unread > 0 {
            row = row.child(badge(unread));
        }
        list = list.child(row);
    }
    let pending = model.domain.pending_items.len();
    let mut buttons = Vec::new();
    if pending > 0 {
        buttons.push((
            format!("Requests ({pending})"),
            Input::Show(Screen::Requests),
        ));
    }
    buttons.push(("New".to_owned(), Input::Show(Screen::NewChat)));
    buttons.push(("Add".to_owned(), Input::Show(Screen::AddFriend)));
    buttons.push(("Me".to_owned(), Input::Show(Screen::Profile)));
    div()
        .flex_col()
        .child(header(tell, "Chats", Some(status(model)), None, buttons))
        .child(scroll().w(width).h(height - HEADER).child(list))
}

fn chat_screen(model: &Model, chat: WindowId, tell: &Actions, width: f32, height: f32) -> Div {
    let title = model
        .domain
        .conversations
        .get(&chat)
        .map(|conv| name(model, chat, conv))
        .unwrap_or_default();
    let online = |friend: &PublicKey| {
        model
            .domain
            .friends
            .get(friend)
            .is_some_and(|info| info.connection != Connection::None)
    };
    let subtitle = match chat {
        WindowId::Friend(friend) if online(&friend) => Some("Online"),
        WindowId::Friend(_) => Some("Offline"),
        WindowId::Group(_)
        | WindowId::Conference(_)
        | WindowId::Console
        | WindowId::Logs
        | WindowId::Files => model
            .domain
            .conversations
            .get(&chat)
            .and_then(|conv| conv.topic.as_deref())
            .filter(|topic| !topic.is_empty()),
    };
    let buttons = match chat {
        WindowId::Group(_) | WindowId::Conference(_) => {
            vec![("Info".to_owned(), Input::Show(Screen::Info(chat)))]
        }
        WindowId::Friend(friend) if can_call(model, &friend) => {
            let mut buttons = vec![(
                "Call".to_owned(),
                Input::Call {
                    friend,
                    video: false,
                },
            )];
            if CAMERA {
                buttons.push((
                    "Video".to_owned(),
                    Input::Call {
                        friend,
                        video: true,
                    },
                ));
            }
            buttons
        }
        WindowId::Friend(_) | WindowId::Console | WindowId::Logs | WindowId::Files => Vec::new(),
    };
    let mut messages = div().w(width).flex_col().gap(2.0).p(3.0);
    if let Some(conv) = model.domain.conversations.get(&chat) {
        for msg in &conv.messages {
            messages = messages.child(bubble(model, tell, chat, msg));
        }
    }
    let send = tell.clone();
    let mut composer = div()
        .w(width)
        .h(COMPOSER)
        .flex_row()
        .items_center()
        .gap(2.0)
        .p(3.0)
        .child(
            input(&model.ui.draft)
                .flex_grow()
                .on_submit(move |_| send(Input::Send)),
        )
        .child(button(tell, "Send", Input::Send));
    if let WindowId::Friend(_) = chat {
        let tell = tell.clone();
        composer = composer.child(
            div()
                .px(3.0)
                .py(2.0)
                .rounded(8.0)
                .bg(ThemeState::get().color(ColorToken::Primary))
                .cursor_pointer()
                .on_click(move |_| pick(tell.clone(), Pick::File))
                .child(
                    text("File")
                        .size(14.0)
                        .color(ThemeState::get().color(ColorToken::TextInverse)),
                ),
        );
    }
    if let Some(notice) = &model.ui.notice {
        composer = composer.child(notice_text(notice));
    }
    div()
        .flex_col()
        .child(header(tell, &title, subtitle, Some(Screen::Chats), buttons))
        .child(
            scroll()
                .w(width)
                .h(height - HEADER - COMPOSER)
                .child(messages),
        )
        .child(composer)
}

fn new_chat(model: &Model, tell: &Actions, width: f32) -> Div {
    let mut form = div()
        .w(width)
        .flex_col()
        .gap(3.0)
        .p(4.0)
        .child(label("Name of the new group"))
        .child(field(&model.ui.group_name, tell, Input::CreateGroup))
        .child(
            div()
                .flex_row()
                .gap(2.0)
                .child(button(tell, "Create group", Input::CreateGroup))
                .child(button(tell, "Create conference", Input::CreateConference)),
        )
        .child(label("Chat ID of a group to join"))
        .child(field(&model.ui.chat_id, tell, Input::JoinGroup))
        .child(label("Password, if the group has one"))
        .child(field(&model.ui.password, tell, Input::JoinGroup))
        .child(
            div()
                .flex_row()
                .child(button(tell, "Join group", Input::JoinGroup)),
        );
    if let Some(notice) = &model.ui.notice {
        form = form.child(notice_text(notice));
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "New chat",
            None,
            Some(Screen::Chats),
            Vec::new(),
        ))
        .child(form)
}

fn info(model: &Model, chat: WindowId, tell: &Actions, width: f32, height: f32) -> Div {
    let theme = ThemeState::get();
    let conv = model.domain.conversations.get(&chat);
    let mut page = div().w(width).flex_col().gap(3.0).p(4.0);
    if let Some(topic) = conv.and_then(|conv| conv.topic.clone()) {
        page = page.child(label("Topic")).child(
            text(topic)
                .size(15.0)
                .color(theme.color(ColorToken::TextPrimary)),
        );
    }
    page = page.child(label("Members"));
    for peer in conv.iter().flat_map(|conv| &conv.peers) {
        page = page.child(
            text(peer.name.clone())
                .size(15.0)
                .color(theme.color(ColorToken::TextPrimary)),
        );
    }
    let members: Vec<_> = conv
        .iter()
        .flat_map(|conv| &conv.peers)
        .map(|peer| peer.id.0)
        .collect();
    let mut friends: Vec<_> = model
        .domain
        .friends
        .keys()
        .filter(|pk| !members.contains(pk))
        .map(|pk| (model.friend_name(pk), *pk))
        .collect();
    friends.sort();
    if !friends.is_empty() {
        page = page.child(label("Invite a friend"));
    }
    for (name, pk) in friends {
        page = page.child(
            div()
                .w_full()
                .flex_row()
                .justify_between()
                .items_center()
                .child(
                    text(name)
                        .size(15.0)
                        .color(theme.color(ColorToken::TextPrimary)),
                )
                .child(button(tell, "Invite", Input::Invite(pk))),
        );
    }
    page = page.child(div().flex_row().child(button(tell, "Leave", Input::Leave)));
    let title = conv.map(|conv| conv.name.clone()).unwrap_or_default();
    div()
        .flex_col()
        .child(header(
            tell,
            &title,
            None,
            Some(Screen::Chat(chat)),
            Vec::new(),
        ))
        .child(scroll().w(width).h(height - HEADER).child(page))
}

fn settings(model: &Model, tell: &Actions, width: f32) -> Div {
    let theme = ThemeState::get();
    let mut page = div().w(width).flex_col().gap(3.0).p(4.0);
    for (toggle, name) in [
        (Toggle::Udp, "UDP: faster, but uses more battery"),
        (Toggle::Ipv6, "IPv6"),
        (Toggle::LocalDiscovery, "Find friends on the local network"),
    ] {
        let on = toggle.get(&model.config);
        page = page.child(
            div()
                .w_full()
                .flex_row()
                .justify_between()
                .items_center()
                .child(
                    text(name)
                        .size(15.0)
                        .color(theme.color(ColorToken::TextPrimary)),
                )
                .child(switch(tell, on, Input::Toggle(toggle))),
        );
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "Settings",
            None,
            Some(Screen::Profile),
            vec![("Devices".to_owned(), Input::Show(Screen::Devices))],
        ))
        .child(page)
}

fn devices(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let theme = ThemeState::get();
    let mut page = div().w(width).flex_col().gap(3.0).p(4.0);
    if let Some(home) = model.config.home {
        page = page
            .child(label("This device shares the account of"))
            .child(
                text(model.friend_name(&home))
                    .size(15.0)
                    .color(theme.color(ColorToken::TextPrimary)),
            );
    } else {
        page = page
            .child(label(
                "Link this profile to an account, with a link from its home",
            ))
            .child(field(&model.ui.link, tell, Input::Link))
            .child(div().flex_row().child(button(tell, "Link", Input::Link)))
            .child(label("Add a device to this account"))
            .child(
                div()
                    .flex_row()
                    .child(button(tell, "Show a link", Input::Pair)),
            );
        if let Some(link) = &model.ui.pair_link {
            let copy = link.clone();
            page = page.child(long_text(link, 40, 13.0)).child(
                div().flex_row().child(
                    div()
                        .px(3.0)
                        .py(2.0)
                        .rounded(8.0)
                        .bg(theme.color(ColorToken::Primary))
                        .cursor_pointer()
                        .on_click(move |_| {
                            clipboard_write(&copy);
                        })
                        .child(
                            text("Copy")
                                .size(14.0)
                                .color(theme.color(ColorToken::TextInverse)),
                        ),
                ),
            );
        }
    }
    page = page.child(label("Devices of the account"));
    for device in devices::list(model) {
        let role = match (device.home, device.this) {
            (true, true) => "Home, this one",
            (true, false) => "Home",
            (false, true) => "This one",
            (false, false) => "",
        };
        let when = devices::when(model, device.online);
        let mut about = div().flex_col().gap(1.0).child(
            text(device.what())
                .size(15.0)
                .color(theme.color(ColorToken::TextPrimary)),
        );
        about = about.child(
            text(if role.is_empty() {
                when
            } else {
                format!("{role} · {when}")
            })
            .size(12.0)
            .color(theme.color(ColorToken::TextSecondary)),
        );
        let mut row = div()
            .w_full()
            .flex_row()
            .justify_between()
            .items_center()
            .child(about);
        // Only the home removes devices. It can't remove itself.
        if model.config.home.is_none() && !device.home {
            row = row.child(button(tell, "Remove", Input::RemoveDevice(device.key)));
        }
        page = page.child(row);
    }
    if let Some(notice) = &model.ui.notice {
        page = page.child(notice_text(notice));
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "Devices",
            None,
            Some(Screen::Settings),
            Vec::new(),
        ))
        .child(scroll().w(width).h(height - HEADER).child(page))
}

fn add_friend(model: &Model, tell: &Actions, width: f32) -> Div {
    let mut form = div()
        .w(width)
        .flex_col()
        .gap(3.0)
        .p(4.0)
        .child(label("Tox ID of the friend"))
        .child(field(&model.ui.friend_id, tell, Input::AddFriend))
        .child(label("Message"))
        .child(field(&model.ui.request, tell, Input::AddFriend))
        .child(
            div()
                .flex_row()
                .child(button(tell, "Add friend", Input::AddFriend)),
        );
    if let Some(notice) = &model.ui.notice {
        form = form.child(notice_text(notice));
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "Add a friend",
            None,
            Some(Screen::Chats),
            Vec::new(),
        ))
        .child(form)
}

fn requests(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let theme = ThemeState::get();
    let mut list = div().w(width).flex_col().gap(3.0).p(4.0);
    for (index, item) in model.domain.pending_items.iter().enumerate() {
        list = list.child(
            div()
                .w_full()
                .flex_col()
                .gap(2.0)
                .child(
                    text(describe(model, item))
                        .size(15.0)
                        .color(theme.color(ColorToken::TextPrimary)),
                )
                .child(
                    div()
                        .flex_row()
                        .gap(2.0)
                        .child(button(tell, "Accept", Input::Accept(index)))
                        .child(button(tell, "Decline", Input::Decline(index))),
                ),
        );
    }
    if model.domain.pending_items.is_empty() {
        list = list.child(label("No requests"));
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "Requests",
            None,
            Some(Screen::Chats),
            Vec::new(),
        ))
        .child(scroll().w(width).h(height - HEADER).child(list))
}

fn profile(model: &Model, tell: &Actions, width: f32) -> Div {
    let theme = ThemeState::get();
    let id = model.domain.tox_id.to_string();
    let lines = long_text(&id, 19, 15.0);
    let copy = id.clone();
    let mut page = div()
        .w(width)
        .flex_col()
        .gap(3.0)
        .p(4.0)
        .child(
            div()
                .flex_row()
                .items_center()
                .gap(3.0)
                .child(avatar_view(
                    own_avatar(model),
                    &model.domain.self_name,
                    64.0,
                ))
                .child({
                    let tell = tell.clone();
                    let theme = ThemeState::get();
                    div()
                        .px(3.0)
                        .py(2.0)
                        .rounded(8.0)
                        .bg(theme.color(ColorToken::Primary))
                        .cursor_pointer()
                        .on_click(move |_| pick(tell.clone(), Pick::Avatar))
                        .child(
                            text("Change picture")
                                .size(14.0)
                                .color(theme.color(ColorToken::TextInverse)),
                        )
                }),
        )
        .child(label("Name"))
        .child(field(&model.ui.name, tell, Input::SaveProfile))
        .child(label("Status message"))
        .child(field(&model.ui.status, tell, Input::SaveProfile))
        .child(
            div()
                .flex_row()
                .child(button(tell, "Save", Input::SaveProfile)),
        )
        .child(label("Your Tox ID. Friends add you with it."))
        .child(lines)
        .child(
            div().flex_row().child(
                div()
                    .px(3.0)
                    .py(2.0)
                    .rounded(8.0)
                    .bg(theme.color(ColorToken::Primary))
                    .cursor_pointer()
                    .on_click(move |_| {
                        clipboard_write(&copy);
                    })
                    .child(
                        text("Copy")
                            .size(14.0)
                            .color(theme.color(ColorToken::TextInverse)),
                    ),
            ),
        );
    if let Some(notice) = &model.ui.notice {
        page = page.child(notice_text(notice));
    }
    div()
        .flex_col()
        .child(header(
            tell,
            "Profile",
            None,
            Some(Screen::Chats),
            vec![("Settings".to_owned(), Input::Show(Screen::Settings))],
        ))
        .child(page)
}

/// Builds the bar at the top of a screen. `back` adds a way back to that
/// screen. The `buttons` go on the right.
fn header(
    tell: &Actions,
    title: &str,
    subtitle: Option<&str>,
    back: Option<Screen>,
    buttons: Vec<(String, Input)>,
) -> Div {
    let theme = ThemeState::get();
    let mut left = div().flex_row().items_center().gap(3.0);
    if let Some(back) = back {
        let tell = tell.clone();
        left = left.child(
            div()
                .px(2.0)
                .cursor_pointer()
                .on_click(move |_| tell(Input::Show(back)))
                .child(
                    text("‹")
                        .size(22.0)
                        .color(theme.color(ColorToken::TextPrimary)),
                ),
        );
    }
    let mut titles = div().flex_col().child(
        text(title.to_owned())
            .size(20.0)
            .color(theme.color(ColorToken::TextPrimary)),
    );
    if let Some(subtitle) = subtitle {
        titles = titles.child(
            text(subtitle.to_owned())
                .size(12.0)
                .color(theme.color(ColorToken::TextSecondary)),
        );
    }
    let mut right = div().flex_row().items_center().gap(2.0);
    for (label, input) in buttons {
        right = right.child(button(tell, &label, input));
    }
    div()
        .w_full()
        .h(HEADER)
        .flex_row()
        .justify_between()
        .items_center()
        .p(3.0)
        .child(left.child(titles))
        .child(right)
}

fn button(tell: &Actions, label: &str, input: Input) -> Div {
    sized_button(tell, label, input, 14.0, 3.0)
}

/// A button for a row of many, e.g. in the bar of a call.
fn small_button(tell: &Actions, label: &str, input: Input) -> Div {
    sized_button(tell, label, input, 13.0, 2.0)
}

fn sized_button(tell: &Actions, label: &str, input: Input, size: f32, padding: f32) -> Div {
    let theme = ThemeState::get();
    let tell = tell.clone();
    div()
        .px(padding)
        .py(2.0)
        .rounded(8.0)
        .bg(theme.color(ColorToken::Primary))
        .cursor_pointer()
        .on_click(move |_| tell(input.clone()))
        .child(
            text(label.to_owned())
                .size(size)
                .no_wrap()
                .color(theme.color(ColorToken::TextInverse)),
        )
}

/// Returns `content` in lines of `width` characters. Tox IDs and links have no
/// spaces for wrapping.
fn long_text(content: &str, width: usize, size: f32) -> Div {
    let theme = ThemeState::get();
    let chars: Vec<char> = content.chars().collect();
    let mut lines = div().flex_col();
    for line in chars.chunks(width.max(1)) {
        lines = lines.child(
            text(line.iter().collect::<String>())
                .size(size)
                .color(theme.color(ColorToken::TextPrimary)),
        );
    }
    lines
}

/// Returns the on or off button of a setting.
fn switch(tell: &Actions, on: bool, input: Input) -> Div {
    let theme = ThemeState::get();
    let tell = tell.clone();
    let (label, bg, fg) = if on {
        ("On", ColorToken::Primary, ColorToken::TextInverse)
    } else {
        ("Off", ColorToken::Surface, ColorToken::TextSecondary)
    };
    div()
        .px(3.0)
        .py(2.0)
        .rounded(8.0)
        .bg(theme.color(bg))
        .border(1.0, theme.color(ColorToken::Border))
        .cursor_pointer()
        .on_click(move |_| tell(input.clone()))
        .child(text(label).size(14.0).color(theme.color(fg)))
}

/// Returns a form field. Enter in it does `submit`.
fn field(data: &SharedTextInputData, tell: &Actions, submit: Input) -> TextInput {
    let tell = tell.clone();
    input(data)
        .w_full()
        .on_submit(move |_| tell(submit.clone()))
}

/// Returns a text input with a visible edge.
fn input(data: &SharedTextInputData) -> TextInput {
    let theme = ThemeState::get();
    text_input(data)
        .rounded(8.0)
        .border(1.0, theme.color(ColorToken::Border))
        .idle_bg_color(theme.color(ColorToken::InputBg))
}

fn label(content: &str) -> Text {
    text(content.to_owned())
        .size(13.0)
        .color(ThemeState::get().color(ColorToken::TextSecondary))
}

/// Shows that calls have no `what`, e.g. no microphone.
pub fn no_device(actions: &Actions, what: &str) {
    actions(Input::Notice(format!("There's no {what} for calls.")));
}

fn notice_text(notice: &str) -> Text {
    text(notice.to_owned())
        .size(12.0)
        .color(ThemeState::get().color(ColorToken::Error))
}

fn badge(count: usize) -> Div {
    let theme = ThemeState::get();
    div()
        .px(2.0)
        .rounded(10.0)
        .bg(theme.color(ColorToken::Primary))
        .child(
            text(count.to_string())
                .size(12.0)
                .color(theme.color(ColorToken::TextInverse)),
        )
}

/// The use of a picked file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// A file to send to the chat on screen.
    File,
    /// A picture for the avatar of the account.
    Avatar,
}

/// Opens the file picker. The picked file goes to `purpose`.
fn pick(tell: Actions, purpose: Pick) {
    // Blinc has no picker on Android. The activity opens the system picker.
    #[cfg(target_os = "android")]
    {
        drop(tell);
        let purpose = match purpose {
            Pick::File => "file",
            Pick::Avatar => "avatar",
        };
        if let Err(e) =
            blinc_core::native_bridge::native_call::<(), _>("rtox", "pick_file", (purpose,))
        {
            log::warn!("No file picker: {e:?}");
        }
    }
    #[cfg(not(target_os = "android"))]
    blinc_app::file_open::open_file_into(move |picked| {
        if let Some(path) = picked {
            let out = std::env::temp_dir().join("rtox-avatar.png");
            tell(picked_input(path.into(), purpose, &out));
        }
    });
}

/// Returns the input for the file at `path` that the user picked for
/// `purpose`. A picture for the avatar is shrunk into `out` first.
pub fn picked_input(path: PathBuf, purpose: Pick, out: &Path) -> Input {
    match purpose {
        Pick::File => Input::SendFile(path),
        Pick::Avatar => match shrink(&path, out) {
            Ok(avatar) => Input::SetAvatar(avatar),
            Err(problem) => Input::Notice(format!("Can't use the picture: {problem}")),
        },
    }
}

/// Returns the round avatar `picture` of `name`, `side` pixels wide. Without a
/// picture, it shows the first letter of the name.
fn avatar_view(picture: Option<PathBuf>, name: &str, side: f32) -> Div {
    let theme = ThemeState::get();
    let circle = div()
        .w(side)
        .h(side)
        .rounded(side / 2.0)
        .bg(theme.color(ColorToken::Surface))
        .justify_center()
        .items_center();
    match picture {
        Some(picture) => circle.child(
            img(picture.to_string_lossy().into_owned())
                .size(side, side)
                .cover()
                .rounded(side / 2.0),
        ),
        None => circle.child(
            text(
                name.chars()
                    .next()
                    .map(|c| c.to_uppercase().collect::<String>())
                    .unwrap_or_default(),
            )
            .size(side / 2.0)
            .color(theme.color(ColorToken::TextSecondary)),
        ),
    }
}

/// Returns the buttons of a file transfer: accept or decline an offer, or
/// cancel a transfer.
fn file_buttons(model: &Model, tell: &Actions, chat: WindowId, file: FileId) -> Option<Div> {
    let WindowId::Friend(friend) = chat else {
        return None;
    };
    let progress = model.domain.file_transfers.get(&file)?;
    let row = div().flex_row().gap(2.0);
    Some(if progress.is_receiving && progress.transferred == 0 {
        row.child(button(tell, "Accept", Input::AcceptFile(friend, file)))
            .child(button(tell, "Decline", Input::CancelFile(friend, file)))
    } else {
        row.child(button(tell, "Cancel", Input::CancelFile(friend, file)))
    })
}

fn bubble(model: &Model, tell: &Actions, chat: WindowId, msg: &Message) -> Div {
    let theme = ThemeState::get();
    let (bg, fg) = if msg.is_self {
        (ColorToken::Primary, ColorToken::TextInverse)
    } else {
        (ColorToken::Surface, ColorToken::TextPrimary)
    };
    let mut bubble = div()
        .flex_col()
        .gap(1.0)
        .px(3.0)
        .py(2.0)
        .rounded(10.0)
        .bg(theme.color(bg));
    if !msg.is_self {
        bubble = bubble.child(
            text(msg.sender.clone())
                .size(12.0)
                .color(theme.color(ColorToken::TextSecondary)),
        );
    }
    bubble = bubble.child(
        text(content(&msg.content))
            .size(15.0)
            .color(theme.color(fg)),
    );
    if let MessageContent::FileTransfer {
        file_id: Some(file),
        size,
        progress,
        ..
    } = &msg.content
    {
        let percent = (progress * 100.0).clamp(0.0, 100.0).round();
        bubble = bubble.child(
            text(format!("{} · {percent}%", format_size(*size)))
                .size(12.0)
                .color(theme.color(fg)),
        );
        if let Some(buttons) = file_buttons(model, tell, chat, *file) {
            bubble = bubble.child(buttons);
        }
    }
    bubble = bubble.child(
        text(msg.timestamp.format("%H:%M").to_string())
            .size(11.0)
            .color(theme.color(ColorToken::TextTertiary)),
    );
    let row = div().w_full().flex_row();
    if msg.is_self {
        row.justify_end().child(bubble)
    } else {
        row.child(bubble)
    }
}

fn name(model: &Model, window: WindowId, conv: &Conversation) -> String {
    match window {
        WindowId::Friend(pk) => model.friend_name(&pk),
        WindowId::Group(_)
        | WindowId::Conference(_)
        | WindowId::Console
        | WindowId::Logs
        | WindowId::Files => conv.name.clone(),
    }
}

/// Returns a short text for `msg`, e.g. for the chat list.
pub fn summary(msg: &Message) -> String {
    let text = content(&msg.content);
    if msg.is_self {
        format!("You: {text}")
    } else {
        text
    }
}

fn content(content: &MessageContent) -> String {
    match content {
        MessageContent::Text(text) => text.clone(),
        MessageContent::List(items) => items.join(", "),
        MessageContent::FileTransfer { name, .. } => format!("File: {name}"),
    }
}
