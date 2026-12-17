use crate::app::is_call;
use crate::avatar::shrink;
use crate::screens::{
    Dialog, Input, Model, Reply, Screen, Toggle, author, is_group, now_ms, value,
};
use crate::theme::{Palette, away, busy, online};
use crate::video::{CAMERA, Pictures, Rgba};
use crate::widgets::{
    Action, BAR, Emphasis, Face, Shape, avatar, badge, button, destructive_button, field,
    filled_icon_button, icon, icon_button, input, key_text, note, problem, section, tell_input,
    title, toggle, top_bar,
};
use blinc_core::{Brush, Color, CornerRadius, DrawContext, Rect};
use blinc_icons::icons;
use blinc_layout::accessibility::{AccessibilityLive, AccessibilityRole, AccessibilitySemantics};
use blinc_layout::prelude::*;
use blinc_layout::widgets::scroll::{Scroll, ScrollConfig, ScrollPhysics};
use blinc_layout::widgets::text_edit::clipboard_write;
use blinc_layout::widgets::text_input::SharedTextInputData;
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tox_client::model::{
    Conversation, FileTransferProgress, Message, MessageContent, MessageStatus, PendingItem,
    TransferStatus, WindowId,
};
use tox_client::quote::{parts, unquoted};
use tox_client::sync::avatars::{friend_avatar, own_avatar};
use tox_client::sync::calls::{OwnCall, can_call, ringing_here};
use tox_client::sync::devices;
use tox_client::sync::facts::can_set_topic;
use tox_client::sync::mute;
use tox_client::utils::{encode_hex, format_size};
use tox_client::view::View;
use toxcore::tox::{Connection, UserStatus};
use toxcore::types::{FileId, GroupChatId, MessageType, PublicKey};

/// Sends the actions of the user to the update loop.
pub type Actions = Arc<dyn Fn(Input) + Send + Sync>;

/// Height of the message composer.
const COMPOSER: f32 = 68.0;

/// The height of the bar over the composer that shows the message we answer.
const REPLY_BAR: f32 = 56.0;

/// The height of a line of problems, e.g. over the composer.
const NOTICE: f32 = 24.0;

/// The height of the bar of a call. It has a line of text and a row of
/// buttons.
const CALL_BAR: f32 = 88.0;

/// The part of the screen width that our own picture takes in a video call.
const OWN_PICTURE: f32 = 0.3;

/// Pixels per unit in Blinc padding, margins and gaps.
const SPACING: f32 = 4.0;

/// The space that bubbles leave free on the other side of the chat.
const OTHER_SIDE: f32 = 48.0;

/// Maximum bubble width.
const BUBBLE_WIDTH: f32 = 560.0;

/// The rounding of the corners of a bubble.
const BUBBLE_CORNER: f32 = 20.0;

/// The rounding of corners between two bubbles of a run.
const JOINED_CORNER: f32 = 4.0;

/// Maximum gap in seconds between messages in a run from one sender.
const RUN_GAP: i64 = 3 * 60;

/// Maximum width of page content.
const PAGE_WIDTH: f32 = 640.0;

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
    let palette = Palette::get();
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
            Screen::Add => add(model, tell, width, height),
            Screen::Profile => profile(model, tell, width, height),
            Screen::Info(chat) => info(model, chat, tell, width, height),
            Screen::Settings => settings(model, tell, width, height),
        }
    };
    let mut root = div()
        .w(area.width)
        .h(area.height)
        .relative()
        .bg(palette.surface)
        .flex_col()
        .child(div().h(area.top));
    let mut content = div().flex_col().child(bar.unwrap_or_else(div)).child(body);
    if model.ui.menu || model.ui.dialog.is_some() {
        // While the menu or a dialog is open, screen readers read nothing else.
        content = content.attr("aria-hidden", "true");
    }
    root = root.child(content);
    if model.ui.menu {
        root = root.child(menu(model, tell, area));
    }
    if let Some(dialog) = model.ui.dialog {
        root = root.child(dialog_view(model, tell, area, dialog));
    }
    root
}

/// Returns true if our call shows video from either side.
fn video_on(model: &Model, pictures: &Pictures) -> bool {
    model.session.call.as_ref().is_some_and(|call| {
        call.connected_at.is_some() && (call.video || pictures.friend().is_some())
    })
}

/// A button of the bar of a call.
struct CallButton {
    icon: &'static str,
    label: String,
    input: Input,
    /// True for the button that ends or declines the call.
    end: bool,
}

impl CallButton {
    fn new(icon: &'static str, label: &str, input: Input) -> Self {
        Self {
            icon,
            label: label.to_owned(),
            input,
            end: false,
        }
    }

    fn end(icon: &'static str, label: &str, input: Input) -> Self {
        Self {
            end: true,
            ..Self::new(icon, label, input)
        }
    }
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
            let mut buttons = vec![CallButton::new(
                icons::PHONE,
                "Answer",
                Input::Call {
                    friend,
                    video: false,
                },
            )];
            if video && CAMERA {
                buttons.push(CallButton::new(
                    icons::VIDEO,
                    "Answer with video",
                    Input::Call {
                        friend,
                        video: true,
                    },
                ));
            }
            buttons.push(CallButton::end(
                icons::PHONE_OFF,
                "Decline",
                Input::HangUp(friend),
            ));
            let what = if video { " with video" } else { "" };
            (format!("{name} is calling{what}"), buttons)
        }
    };
    let palette = Palette::get();
    let mut row = div().flex_row().items_center().gap(2.0);
    for button in buttons {
        let action = Some(tell_input(tell, button.input));
        row = row.child(if button.end {
            icon_button(button.icon, &button.label, Color::WHITE, action).bg(busy())
        } else {
            icon_button(
                button.icon,
                &button.label,
                palette.on_secondary_container,
                action,
            )
            .bg(palette.secondary_container)
        });
    }
    Some(
        div()
            .w(width)
            .h(CALL_BAR)
            .flex_col()
            .justify_center()
            .gap(1.0)
            .px(4.0)
            .bg(palette.surface_container_high)
            .child(
                div()
                    .accessibility(
                        AccessibilitySemantics::new(AccessibilityRole::Text)
                            .live(AccessibilityLive::Polite, true),
                    )
                    .child(text(label).size(14.0).medium().color(palette.on_surface)),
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
fn call_buttons(model: &Model, call: &OwnCall, video: bool) -> Vec<CallButton> {
    let mut buttons = Vec::new();
    if call.connected_at.is_some() {
        buttons.push(if call.muted {
            CallButton::new(icons::MIC_OFF, "Unmute", Input::Mute(false))
        } else {
            CallButton::new(icons::MIC, "Mute", Input::Mute(true))
        });
        if CAMERA {
            buttons.push(if call.video {
                CallButton::new(icons::VIDEO_OFF, "Camera off", Input::Film(false))
            } else {
                CallButton::new(icons::VIDEO, "Camera", Input::Film(true))
            });
        }
        if video {
            buttons.push(if model.ui.chat_in_call {
                CallButton::new(icons::VIDEO, "Video", Input::ChatInCall(false))
            } else {
                CallButton::new(icons::MESSAGE_SQUARE, "Chat", Input::ChatInCall(true))
            });
        }
        if cfg!(target_os = "android") {
            buttons.push(if model.ui.speaker {
                CallButton::new(icons::PHONE, "Earpiece", Input::Speaker(false))
            } else {
                CallButton::new(icons::VOLUME_2, "Speaker", Input::Speaker(true))
            });
        }
    }
    buttons.push(CallButton::end(
        icons::PHONE_OFF,
        "Hang up",
        Input::HangUp(call.friend),
    ));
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
        Connection::Tcp => "Online (TCP)",
        Connection::Udp => "Online",
    }
}

/// Returns what a pending request or invite is about.
pub fn describe(model: &Model, item: &PendingItem) -> String {
    match item {
        PendingItem::FriendRequest { pk, message } => {
            format!("Friend request from {}: {message}", encode_hex(&pk.0))
        }
        PendingItem::GroupInvite {
            friend, group_name, ..
        } => format!("{} invites you to {group_name}", model.friend_name(friend)),
        PendingItem::ConferenceInvite { friend, .. } => {
            format!("{} invites you to a conference", model.friend_name(friend))
        }
    }
}

/// Returns the colour of the dot that shows whether `friend` is online.
fn presence(model: &Model, friend: &PublicKey) -> Color {
    let connected = model
        .domain
        .friends
        .get(friend)
        .is_some_and(|info| info.connection != Connection::None);
    match model.session.friend_statuses.get(friend) {
        _ if !connected => Palette::get().outline,
        Some(UserStatus::Away) => away(),
        Some(UserStatus::Busy) => busy(),
        Some(UserStatus::None) | None => online(),
    }
}

/// Returns the colour of the dot of our own profile.
fn own_presence(model: &Model) -> Color {
    match model.domain.self_status_type {
        _ if model.domain.self_connection_status == Connection::None => Palette::get().outline,
        UserStatus::Away => away(),
        UserStatus::Busy => busy(),
        UserStatus::None => online(),
    }
}

/// Returns the line under the name of `friend`. It says if the friend is
/// typing. Otherwise it shows the status message, or the presence.
fn friend_subtitle(model: &Model, friend: &PublicKey) -> String {
    let Some(info) = model.domain.friends.get(friend) else {
        return String::new();
    };
    if info.is_typing {
        return "Typing…".to_owned();
    }
    if !info.status_message.trim().is_empty() {
        return info.status_message.clone();
    }
    match model.session.friend_statuses.get(friend) {
        _ if info.connection == Connection::None => "Offline",
        Some(UserStatus::Away) => "Away",
        Some(UserStatus::Busy) => "Busy",
        Some(UserStatus::None) | None => "Online",
    }
    .to_owned()
}

/// Returns the line under a group name. It shows the topic if there is one,
/// and the number of people otherwise.
fn group_subtitle(conv: &Conversation) -> String {
    match conv.topic.as_deref().map(str::trim) {
        Some(topic) if !topic.is_empty() => topic.to_owned(),
        _ => people(conv),
    }
}

/// Returns the number of people in a group.
fn people(conv: &Conversation) -> String {
    match conv.peers.len() {
        1 => "1 person".to_owned(),
        people => format!("{people} people"),
    }
}

/// Returns true if `friend` is typing a message to us.
fn typing(model: &Model, friend: &PublicKey) -> bool {
    model
        .domain
        .friends
        .get(friend)
        .is_some_and(|info| info.is_typing)
}

/// Returns the avatar of the chat `window`, `side` pixels wide.
fn chat_avatar(model: &Model, window: WindowId, name: &str, side: f32) -> Div {
    match window {
        WindowId::Friend(pk) => avatar(
            friend_avatar(model, pk),
            Face::Key(&pk.0),
            side,
            Shape::Round,
            Some(presence(model, &pk)),
        ),
        WindowId::Group(chat) => avatar(None, Face::Key(&chat.0), side, Shape::Square, None),
        WindowId::Conference(chat) => avatar(None, Face::Key(&chat.0), side, Shape::Square, None),
        WindowId::Console | WindowId::Logs | WindowId::Files => {
            avatar(None, Face::Letter(name), side, Shape::Round, None)
        }
    }
}

/// Returns our own avatar, `side` pixels wide.
fn own_avatar_view(model: &Model, side: f32) -> Div {
    avatar(
        own_avatar(model),
        Face::Key(&model.domain.tox_id.0[..32]),
        side,
        Shape::Round,
        Some(own_presence(model)),
    )
}

fn chat_list(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let palette = Palette::get();
    let me = div()
        .flex_row()
        .items_center()
        .gap(3.0)
        .p(1.0)
        .rounded(12.0)
        .cursor_pointer()
        .attr("role", "button")
        .attr("aria-label", format!("Profile, {}", status(model)))
        .on_click({
            let tell = tell.clone();
            move |_| tell(Input::Show(Screen::Profile))
        })
        .child(own_avatar_view(model, 36.0))
        .child(
            div()
                .flex_col()
                .child(if model.domain.self_name.is_empty() {
                    text("Set your name")
                        .size(16.0)
                        .medium()
                        .color(palette.primary)
                } else {
                    text(model.domain.self_name.clone())
                        .size(16.0)
                        .medium()
                        .no_wrap()
                        .color(palette.on_surface)
                })
                .child(
                    text(status(model))
                        .size(12.0)
                        .color(palette.on_surface_variant),
                ),
        );
    let bar = top_bar(
        width,
        Some(icon_button(
            icons::MENU,
            "Menu",
            palette.on_surface,
            Some(tell_input(tell, Input::Menu(true))),
        )),
        me,
        Vec::new(),
    );
    let items = chats(model);
    let body_height = height - BAR;
    let body = if items.is_empty() && model.domain.pending_items.is_empty() {
        welcome(model, tell, width, body_height)
    } else {
        // Leave room under the last chat so that the add button doesn't cover it.
        let mut list = div().w(width).flex_col().pb(22.0);
        for (index, item) in model.domain.pending_items.iter().enumerate() {
            list = list.child(pending_card(model, tell, index, item));
        }
        for item in items {
            list = list.child(chat_row(model, tell, item));
        }
        div()
            .w(width)
            .h(body_height)
            .relative()
            .child(scroll().w(width).h(body_height).child(list))
            .child(
                div()
                    .absolute()
                    .right(16.0)
                    .bottom(16.0)
                    .w(56.0)
                    .h(56.0)
                    .rounded(16.0)
                    .bg(palette.primary_container)
                    .shadow_md()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .attr("role", "button")
                    .attr("aria-label", "Add a friend or group")
                    .on_click({
                        let tell = tell.clone();
                        move |_| tell(Input::Show(Screen::Add))
                    })
                    .child(icon(icons::PLUS, 24.0, palette.on_primary_container)),
            )
    };
    div().flex_col().child(bar).child(body)
}

/// Returns the chat list for a profile without chats. It explains how to add
/// a friend.
fn welcome(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let palette = Palette::get();
    let id = model.domain.tox_id.to_string();
    let short: String = id.chars().take(8).collect();
    div()
        .w(width)
        .h(height)
        .flex_col()
        .items_center()
        .justify_center()
        .gap(2.0)
        .p(8.0)
        .child(
            div()
                .attr("role", "heading")
                .child(text("No chats yet").size(24.0).color(palette.on_surface)),
        )
        .child(note("Add a friend by Tox ID or share your own."))
        .child(div().h(16.0))
        .child(button(
            Emphasis::Filled,
            "Add a friend",
            Some(tell_input(tell, Input::Show(Screen::Add))),
        ))
        .child(button(
            Emphasis::Tonal,
            &format!("Copy my Tox ID ({short}…)"),
            Some(copy(id)),
        ))
}

/// Returns the action that copies `content` to the clipboard.
fn copy(content: String) -> Action {
    Arc::new(move || {
        clipboard_write(&content);
    })
}

/// Returns the card of a friend request or chat invite on the chat list.
fn pending_card(model: &Model, tell: &Actions, index: usize, item: &PendingItem) -> Div {
    let palette = Palette::get();
    let (bg, fg) = match item {
        PendingItem::FriendRequest { .. } => {
            (palette.primary_container, palette.on_primary_container)
        }
        PendingItem::GroupInvite { .. } | PendingItem::ConferenceInvite { .. } => {
            (palette.tertiary_container, palette.on_tertiary_container)
        }
    };
    let mut card = div()
        .mx(3.0)
        .my(1.5)
        .p(4.0)
        .rounded(12.0)
        .bg(bg)
        .flex_col()
        .gap(2.5);
    let decline = button(
        Emphasis::Outlined,
        "Decline",
        Some(tell_input(tell, Input::Decline(index))),
    );
    let accept_label = match item {
        PendingItem::FriendRequest { pk, message } => {
            card = card.child(
                div()
                    .flex_row()
                    .items_center()
                    .gap(3.0)
                    .child(avatar(None, Face::Key(&pk.0), 36.0, Shape::Round, None))
                    .child(
                        div()
                            .flex_col()
                            .flex_shrink()
                            .min_w(0.0)
                            .child(text("Friend request").size(14.0).medium().color(fg))
                            .child(
                                text(grouped(&encode_hex(&pk.0)))
                                    .size(12.0)
                                    .monospace()
                                    .color(fg),
                            ),
                    ),
            );
            if !message.trim().is_empty() {
                card = card.child(text(message.clone()).size(14.0).color(fg));
            }
            "Accept"
        }
        PendingItem::GroupInvite {
            friend, group_name, ..
        } => {
            card = card
                .child(
                    text(format!("Group invite from {}", model.friend_name(friend)))
                        .size(14.0)
                        .medium()
                        .color(fg),
                )
                .child(
                    text(if group_name.is_empty() {
                        "A group".to_owned()
                    } else {
                        group_name.clone()
                    })
                    .size(16.0)
                    .color(fg),
                );
            "Join"
        }
        PendingItem::ConferenceInvite { friend, .. } => {
            card = card
                .child(
                    text(format!(
                        "Conference invite from {}",
                        model.friend_name(friend)
                    ))
                    .size(14.0)
                    .medium()
                    .color(fg),
                )
                .child(
                    text("A conference, which older apps use instead of groups")
                        .size(16.0)
                        .color(fg),
                );
            "Join"
        }
    };
    card.child(
        div()
            .flex_row()
            .justify_end()
            .gap(2.0)
            .child(decline)
            .child(button(
                Emphasis::Filled,
                accept_label,
                Some(tell_input(tell, Input::Accept(index))),
            )),
    )
}

/// Returns a row of the chat list.
fn chat_row(model: &Model, tell: &Actions, item: ChatItem) -> Div {
    let palette = Palette::get();
    let ChatItem { window, name, last } = item;
    let unread = model.ui.unread_count(window);
    let now = model.time_provider.now_local();
    let friend_typing = matches!(window, WindowId::Friend(pk) if typing(model, &pk));
    let preview = if friend_typing {
        "Typing…".to_owned()
    } else {
        match (last, window) {
            (Some(msg), _) => preview(model, msg, window),
            (None, WindowId::Friend(pk)) => friend_subtitle(model, &pk),
            (None, _) => model
                .domain
                .conversations
                .get(&window)
                .map(group_subtitle)
                .unwrap_or_default(),
        }
    };
    let time = last.map(|msg| short_time(msg.timestamp, now));
    let mut label = format!("{name}, {preview}");
    if let Some(time) = &time {
        label.push_str(&format!(", {time}"));
    }
    let muted = mute::active(model, window, now_ms(model)).is_some();
    if muted {
        label.push_str(", muted");
    }
    if unread > 0 {
        label.push_str(&format!(", {unread} unread"));
    }
    let mut top = div().w_full().flex_row().items_center().gap(2.0).child(
        div().flex_grow().flex_shrink().min_w(0.0).child({
            let name = text(name.clone())
                .size(16.0)
                .no_wrap()
                .color(palette.on_surface);
            if unread > 0 { name.bold() } else { name }
        }),
    );
    if let Some(time) = time {
        top = top.child(
            text(time)
                .size(11.0)
                .no_wrap()
                .color(palette.on_surface_variant),
        );
    }
    let mut bottom =
        div().w_full().flex_row().items_center().gap(2.0).child(
            div().flex_grow().flex_shrink().min_w(0.0).child(
                text(preview).size(14.0).no_wrap().color(if friend_typing {
                    palette.primary
                } else {
                    palette.on_surface_variant
                }),
            ),
        );
    if muted {
        bottom = bottom.child(icon(icons::BELL_OFF, 16.0, palette.on_surface_variant));
    }
    if unread > 0 {
        bottom = bottom.child(badge(unread, muted));
    }
    let tell = tell.clone();
    div().w_full().px(2.0).py(0.5).child(
        div()
            .w_full()
            .flex_row()
            .items_center()
            .gap(3.5)
            .px(3.0)
            .py(2.5)
            .rounded(16.0)
            .cursor_pointer()
            .attr("role", "button")
            .attr("aria-label", label)
            .on_click(move |_| tell(Input::Show(Screen::Chat(window))))
            .child(chat_avatar(model, window, &name, 44.0))
            .child(
                div()
                    .flex_col()
                    .flex_grow()
                    .flex_shrink()
                    .min_w(0.0)
                    .gap(0.5)
                    .child(top)
                    .child(bottom),
            ),
    )
}

/// Returns `msg` in one line for the chat list.
fn preview(model: &Model, msg: &Message, window: WindowId) -> String {
    let text = unquoted(&content(&msg.content)).replace('\n', " ");
    let who = author(model, window, msg);
    match (msg.message_type, window) {
        (MessageType::Action, _) => format!("* {who} {text}"),
        (MessageType::Normal, WindowId::Friend(_)) if !msg.is_self => text,
        (MessageType::Normal, _) if msg.is_system() => text,
        (MessageType::Normal, _) => format!("{who}: {text}"),
    }
}

/// Returns the menu. It opens over the left side of the screen.
fn menu(model: &Model, tell: &Actions, area: Area) -> Div {
    let palette = Palette::get();
    let sheet_width = (area.width - 56.0).min(320.0);
    let item = |icon_path: &str, label: &str, screen: Screen, selected: bool| {
        let mut row = div()
            .h(56.0)
            .flex_row()
            .items_center()
            .gap(3.0)
            .px(4.0)
            .rounded(28.0)
            .cursor_pointer()
            .attr("role", "button")
            .attr("aria-label", label)
            .on_click({
                let tell = tell.clone();
                move |_| tell(Input::Show(screen))
            })
            .child(icon(icon_path, 24.0, palette.on_surface_variant))
            .child(
                text(label.to_owned())
                    .size(14.0)
                    .medium()
                    .color(palette.on_surface),
            );
        if selected {
            row = row.bg(palette.secondary_container);
        }
        row
    };
    let name = if model.domain.self_name.is_empty() {
        "New profile".to_owned()
    } else {
        model.domain.self_name.clone()
    };
    let me = div()
        .h(64.0)
        .flex_row()
        .items_center()
        .gap(3.0)
        .px(4.0)
        .rounded(32.0)
        .bg(palette.secondary_container)
        .cursor_pointer()
        .attr("role", "button")
        .attr("aria-label", format!("{name}, {}", status(model)))
        .on_click({
            let tell = tell.clone();
            move |_| tell(Input::Show(Screen::Profile))
        })
        .child(own_avatar_view(model, 36.0))
        .child(
            div()
                .flex_col()
                .child(
                    text(name)
                        .size(14.0)
                        .medium()
                        .no_wrap()
                        .color(palette.on_secondary_container),
                )
                .child(
                    text(status(model))
                        .size(12.0)
                        .color(palette.on_surface_variant),
                ),
        );
    let sheet = div()
        .w(sheet_width)
        .h(area.height)
        .flex_col()
        .gap(1.0)
        .pt(area.top / SPACING + 3.0)
        .px(3.0)
        .bg(palette.surface_container_low)
        .rounded_corners(0.0, 16.0, 16.0, 0.0)
        .attr("role", "dialog")
        .child(
            div().px(4.0).py(3.0).child(
                text("Profiles")
                    .size(14.0)
                    .medium()
                    .color(palette.on_surface_variant),
            ),
        )
        .child(me)
        .child(
            div()
                .h(1.0)
                .mx(4.0)
                .my(2.0)
                .bg(palette.outline.with_alpha(0.4)),
        )
        .child(item(icons::USER, "Profile", Screen::Profile, false))
        .child(item(icons::SETTINGS, "Settings", Screen::Settings, false));
    // Scrolled content draws after the rest of the screen. An overlay draws
    // after that.
    div()
        .absolute()
        .top(0.0)
        .left(0.0)
        .w(area.width)
        .h(area.height)
        .overlay_root()
        .stack_layer()
        .flex_row()
        .child(sheet)
        .child(
            div()
                .flex_grow()
                .h(area.height)
                .bg(palette.scrim)
                .attr("role", "button")
                .attr("aria-label", "Close the menu")
                .on_click({
                    let tell = tell.clone();
                    move |_| tell(Input::Menu(false))
                }),
        )
}

/// Returns the Back button to the parent of `screen`.
fn back_button(tell: &Actions, screen: Screen) -> Option<Div> {
    let back = screen.parent()?;
    Some(icon_button(
        icons::ARROW_LEFT,
        "Back",
        Palette::get().on_surface,
        Some(tell_input(tell, Input::Show(back))),
    ))
}

/// Returns a page with a title and a Back button. The content goes in a
/// column that scrolls.
fn page(
    model: &Model,
    tell: &Actions,
    screen: Screen,
    heading: &str,
    width: f32,
    height: f32,
    content: Vec<Div>,
) -> Div {
    let inner = (width - 40.0).min(PAGE_WIDTH);
    let mut column = div().w(inner).flex_col().gap(4.0).py(5.0);
    for part in content {
        column = column.child(part);
    }
    div()
        .flex_col()
        .child(top_bar(
            width,
            back_button(tell, screen),
            title(heading),
            Vec::new(),
        ))
        .child(
            page_scroll(model, screen)
                .w(width)
                .h(height - BAR)
                .child(div().w(width).flex_col().items_center().child(column)),
        )
}

/// Returns the scroll container of the page `screen`. The scroll position
/// stays while the page is on screen.
fn page_scroll(model: &Model, screen: Screen) -> Scroll {
    let fresh = || Arc::new(Mutex::new(ScrollPhysics::new(ScrollConfig::no_bounce())));
    let Ok(mut shown) = model.ui.page_scroll.lock() else {
        return Scroll::with_physics(fresh());
    };
    let physics = match &*shown {
        Some((page, physics)) if *page == screen => physics.clone(),
        _ => {
            let physics = fresh();
            *shown = Some((screen, physics.clone()));
            physics
        }
    };
    Scroll::with_physics(physics)
}

fn chat_screen(model: &Model, chat: WindowId, tell: &Actions, width: f32, height: f32) -> Div {
    let palette = Palette::get();
    let conv = model.domain.conversations.get(&chat);
    let name = conv.map(|conv| name(model, chat, conv)).unwrap_or_default();
    let (subtitle, highlight) = match chat {
        WindowId::Friend(friend) => (friend_subtitle(model, &friend), typing(model, &friend)),
        WindowId::Group(_)
        | WindowId::Conference(_)
        | WindowId::Console
        | WindowId::Logs
        | WindowId::Files => (conv.map(group_subtitle).unwrap_or_default(), false),
    };
    let heading = div()
        .flex_row()
        .items_center()
        .gap(3.0)
        .p(1.0)
        .rounded(12.0)
        .cursor_pointer()
        .attr("role", "button")
        .attr("aria-label", format!("About {name}"))
        .on_click({
            let tell = tell.clone();
            move |_| tell(Input::Show(Screen::Info(chat)))
        })
        .child(chat_avatar(model, chat, &name, 38.0))
        .child(
            div()
                .flex_col()
                .flex_shrink()
                .min_w(0.0)
                .child(
                    div().attr("role", "heading").child(
                        text(name.clone())
                            .size(16.0)
                            .medium()
                            .no_wrap()
                            .color(palette.on_surface),
                    ),
                )
                .child(
                    // Screen readers announce changes, e.g. when the friend
                    // types.
                    div()
                        .accessibility(
                            AccessibilitySemantics::new(AccessibilityRole::Text)
                                .live(AccessibilityLive::Polite, true),
                        )
                        .child(text(subtitle).size(12.0).no_wrap().color(if highlight {
                            palette.primary
                        } else {
                            palette.on_surface_variant
                        })),
                ),
        );
    let mut actions = Vec::new();
    if let WindowId::Friend(friend) = chat {
        let callable = can_call(model, &friend);
        let call = |video| callable.then(|| tell_input(tell, Input::Call { friend, video }));
        actions.push(icon_button(
            icons::PHONE,
            &format!("Call {name}"),
            palette.on_surface,
            call(false),
        ));
        if CAMERA {
            actions.push(icon_button(
                icons::VIDEO,
                &format!("Video call {name}"),
                palette.on_surface,
                call(true),
            ));
        }
    }
    actions.push(icon_button(
        icons::INFO,
        &format!("About {name}"),
        palette.on_surface,
        Some(tell_input(tell, Input::Show(Screen::Info(chat)))),
    ));
    let bar = top_bar(
        width,
        back_button(tell, Screen::Chat(chat)),
        heading,
        actions,
    );

    let notice = model.ui.notice.as_deref();
    let reply = model.ui.reply.as_ref();
    let list_height = height
        - BAR
        - COMPOSER
        - if notice.is_some() { NOTICE } else { 0.0 }
        - if reply.is_some() { REPLY_BAR } else { 0.0 };
    let mut messages = div()
        .w(width)
        .min_h(list_height)
        .flex_col()
        .justify_end()
        .px(4.0)
        .py(2.0)
        .gap(0.5);
    match conv.filter(|conv| !conv.messages.is_empty()) {
        Some(conv) => {
            let now = model.time_provider.now_local();
            let bubble_width = (width - 32.0 - OTHER_SIDE).min(BUBBLE_WIDTH);
            for (index, msg) in conv.messages.iter().enumerate() {
                let previous = index.checked_sub(1).and_then(|i| conv.messages.get(i));
                let next = conv.messages.get(index + 1);
                let day = msg.timestamp.date_naive();
                if previous.is_none_or(|previous| previous.timestamp.date_naive() != day) {
                    messages = messages.child(day_heading(day, now));
                }
                let run = Run {
                    first: previous.is_none_or(|previous| !in_run(previous, msg)),
                    last: next.is_none_or(|next| !in_run(msg, next)),
                };
                messages = messages.child(bubble(model, tell, chat, msg, run, bubble_width));
            }
        }
        None => {
            messages = messages
                .justify_center()
                .items_center()
                .child(note(&format!("Say hello to {name}.")));
        }
    }
    follow_newest(model, chat, conv);

    let mut composer = div()
        .w(width)
        .h(COMPOSER)
        .flex_row()
        .items_center()
        .gap(2.0)
        .px(3.0);
    if let WindowId::Friend(_) = chat {
        let tell = tell.clone();
        composer = composer.child(icon_button(
            icons::PAPERCLIP,
            "Send a file",
            palette.on_surface_variant,
            Some(Arc::new(move || pick(tell.clone(), Pick::File))),
        ));
    }
    let typed = tell.clone();
    let send = tell.clone();
    let empty = model
        .ui
        .draft
        .lock()
        .map(|draft| draft.value.trim().is_empty())
        .unwrap_or(true);
    composer = composer
        .child(
            input(&model.ui.draft)
                .flex_grow()
                .rounded(24.0)
                .idle_bg_color(palette.surface_container_low)
                .accessibility_label("Message".to_owned())
                .on_change(move |_| typed(Input::Typed))
                .on_submit(move |_| send(Input::Send)),
        )
        .child(filled_icon_button(
            icons::SEND_HORIZONTAL,
            "Send",
            (!empty).then(|| tell_input(tell, Input::Send)),
        ));
    let mut screen = div().flex_col().child(bar).child(
        scroll()
            .bind(&model.ui.messages)
            .w(width)
            .h(list_height)
            .child(messages),
    );
    if let Some(notice) = notice {
        screen = screen.child(div().h(NOTICE).px(5.0).child(problem(notice)));
    }
    if let Some(reply) = reply {
        screen = screen.child(reply_bar(tell, reply, width));
    }
    screen.child(composer)
}

/// Scrolls to the newest message of `chat` when the chat opens. A new message
/// also scrolls if the bottom was on screen.
fn follow_newest(model: &Model, chat: WindowId, conv: Option<&Conversation>) {
    let newest = conv
        .and_then(|conv| conv.messages.last())
        .map(|msg| msg.internal_id);
    let Ok(mut shown) = model.ui.shown.lock() else {
        return;
    };
    let now = Some((chat, newest));
    if *shown == now {
        return;
    }
    let opened = shown.is_none_or(|(window, _)| window != chat);
    if opened || model.ui.messages.is_at_bottom() {
        model.ui.messages.scroll_to_bottom();
    }
    *shown = now;
}

/// The place of a bubble in a run of messages from one sender.
#[derive(Debug, Clone, Copy)]
struct Run {
    first: bool,
    last: bool,
}

/// Returns true if `below` continues the run of `above`: same sender, same day,
/// and close in time.
fn in_run(above: &Message, below: &Message) -> bool {
    above.is_self == below.is_self
        && above.sender_pk == below.sender_pk
        && above.sender == below.sender
        && above.timestamp.date_naive() == below.timestamp.date_naive()
        && (below.timestamp - above.timestamp).num_seconds() < RUN_GAP
}

/// Returns the heading of a day in a chat.
fn day_heading(day: NaiveDate, now: DateTime<FixedOffset>) -> Div {
    let palette = Palette::get();
    let today = now.date_naive();
    let label = if day == today {
        "Today".to_owned()
    } else if today.pred_opt() == Some(day) {
        "Yesterday".to_owned()
    } else if day.year() == today.year() {
        day.format("%-d %b").to_string()
    } else {
        day.format("%-d %b %Y").to_string()
    };
    div().w_full().flex_row().justify_center().py(2.5).child(
        div()
            .px(3.0)
            .py(1.0)
            .rounded(12.0)
            .bg(palette.surface_container_high)
            .attr("role", "heading")
            .child(
                text(label)
                    .size(12.0)
                    .medium()
                    .color(palette.on_surface_variant),
            ),
    )
}

/// Returns the time of a message on the chat list: the time today, the day of
/// the week in the last week, and the date before that.
/// Returns "Muted", or "Muted until 18:30" for a mute that ends at `until`
/// (ms since the Unix epoch).
fn muted_text(until: Option<u64>, now: DateTime<FixedOffset>) -> String {
    let Some(end) = until
        .and_then(|until| i64::try_from(until).ok())
        .and_then(DateTime::from_timestamp_millis)
        .map(|end| end.with_timezone(now.offset()))
    else {
        return "Muted".to_owned();
    };
    if end.date_naive() == now.date_naive() {
        format!("Muted until {}", end.format("%H:%M"))
    } else {
        format!("Muted until {}", end.format("%-d %b, %H:%M"))
    }
}

/// Returns the notification settings of the chat `window`.
fn notifications(model: &Model, tell: &Actions, window: WindowId) -> Div {
    let now = model.time_provider.now_local();
    let active = mute::active(model, window, now_ms(model)).cloned();
    let mut content = vec![toggle(
        tell,
        "Mute",
        &active.as_ref().map_or_else(
            || "Every message notifies".to_owned(),
            |mute| muted_text(mute.until, now),
        ),
        active.is_some(),
        if active.is_some() {
            Input::Unmute(window)
        } else {
            Input::Ask(Dialog::Mute(window))
        },
    )];
    if let Some(mute) = active.filter(|_| is_group(window)) {
        content.push(toggle(
            tell,
            "Still notify me when mentioned",
            "When someone writes your name",
            mute.mentions,
            Input::MuteMentions(window, !mute.mentions),
        ));
    }
    section("Notifications", content)
}

fn short_time(time: DateTime<FixedOffset>, now: DateTime<FixedOffset>) -> String {
    let (day, today) = (time.date_naive(), now.date_naive());
    if day == today {
        time.format("%H:%M").to_string()
    } else if (today - day).num_days() < 7 {
        time.format("%a").to_string()
    } else if day.year() == today.year() {
        time.format("%-d %b").to_string()
    } else {
        time.format("%-d/%-m/%y").to_string()
    }
}

/// Whether our message reached the friend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Not confirmed yet. The friend may be offline, or the receipt hasn't
    /// come back.
    Pending,
    /// Accepted by toxcore with no delivery receipt. Groups have no receipts.
    Sent,
    /// The friend sent a receipt.
    Delivered,
    Failed,
}

impl Delivery {
    /// Returns the delivery of `msg` in `chat`. Returns None for incoming
    /// messages.
    fn of(chat: WindowId, msg: &Message) -> Option<Self> {
        let receipts = matches!(chat, WindowId::Friend(_));
        match msg.status {
            MessageStatus::Incoming => None,
            MessageStatus::Pending | MessageStatus::Sending => Some(Self::Pending),
            MessageStatus::Sent(_) if receipts => Some(Self::Pending),
            MessageStatus::Sent(_) => Some(Self::Sent),
            MessageStatus::Received => Some(Self::Delivered),
            MessageStatus::Failed => Some(Self::Failed),
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Pending => icons::CLOCK,
            Self::Sent => icons::CHECK,
            Self::Delivered => icons::CHECK_CHECK,
            Self::Failed => icons::CIRCLE_ALERT,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Pending => "not delivered yet",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Failed => "not sent",
        }
    }
}

/// Returns a message on its side of the chat. Corners are small where a bubble
/// joins the bubbles of its run. The last bubble of a run shows the time.
fn bubble(
    model: &Model,
    tell: &Actions,
    chat: WindowId,
    msg: &Message,
    run: Run,
    max_width: f32,
) -> Div {
    let palette = Palette::get();
    let ours = msg.is_self;
    let (bg, fg) = if ours {
        (palette.primary_container, palette.on_primary_container)
    } else {
        (palette.surface_container_highest, palette.on_surface)
    };
    let above = if run.first {
        BUBBLE_CORNER
    } else {
        JOINED_CORNER
    };
    let below = if run.last {
        BUBBLE_CORNER
    } else {
        JOINED_CORNER
    };
    let (top_left, top_right, bottom_right, bottom_left) = if ours {
        (BUBBLE_CORNER, above, below, BUBBLE_CORNER)
    } else {
        (above, BUBBLE_CORNER, BUBBLE_CORNER, below)
    };
    let call = is_call(model, chat, msg);
    let file = matches!(msg.content, MessageContent::FileTransfer { .. });
    let delivery = Delivery::of(chat, msg).filter(|_| !call && !file);
    let who = author(model, chat, msg);
    let body = content(&msg.content);
    let time = msg.timestamp.format("%H:%M").to_string();
    let spoken = parts(&body)
        .into_iter()
        .map(|part| {
            if part.quote {
                format!("quoting \"{}\",", part.text)
            } else {
                part.text
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut label = match msg.message_type {
        MessageType::Action => format!("{who} {spoken}, {time}"),
        MessageType::Normal => format!("{who}: {spoken}, {time}"),
    };
    if let Some(delivery) = delivery {
        label.push_str(&format!(", {}", delivery.describe()));
    }
    let mut bubble = div()
        .max_w(max_width)
        .flex_col()
        .gap(0.5)
        .px(3.0)
        .py(1.5)
        .rounded_corners(top_left, top_right, bottom_right, bottom_left)
        .bg(bg)
        .accessibility(AccessibilitySemantics::new(AccessibilityRole::Text))
        .attr("aria-label", label);
    let group = !matches!(chat, WindowId::Friend(_));
    if group && !ours && run.first && !msg.is_system() {
        bubble = bubble.child(
            text(msg.sender.clone())
                .size(12.0)
                .medium()
                .color(palette.primary),
        );
    }
    let shown = match msg.message_type {
        MessageType::Action => format!("* {who} {body}"),
        MessageType::Normal => body,
    };
    // Show the delivery icon of an undelivered message even without the time.
    let mut stamp = (run.last
        || delivery
            .is_some_and(|delivery| delivery != Delivery::Delivered && delivery != Delivery::Sent))
    .then(|| {
        let stamp_colour = fg.with_alpha(0.7);
        let mut stamp = div().flex_row().justify_end().items_center().gap(0.75);
        if run.last {
            stamp = stamp.child(text(time).size(11.0).color(stamp_colour));
        }
        if let Some(delivery) = delivery {
            let colour = if delivery == Delivery::Failed {
                palette.error
            } else {
                stamp_colour
            };
            stamp = stamp.child(icon(delivery.icon(), 14.0, colour));
        }
        stamp
    });
    if let MessageContent::FileTransfer {
        file_id,
        name,
        size,
        progress,
        ..
    } = &msg.content
    {
        let live = file_id.and_then(|file| model.domain.file_transfers.get(&file));
        let (line, moving) = file_state(live, *size, *progress);
        bubble = bubble.min_w(FILE_WIDTH.min(max_width)).child(
            div()
                .flex_row()
                .items_center()
                .gap(2.5)
                .child(file_tile(name, fg))
                .child(
                    div()
                        .flex_col()
                        .flex_shrink()
                        .min_w(0.0)
                        .child(text(name.clone()).size(16.0).no_wrap().color(fg))
                        .child(text(line).size(12.0).color(fg.with_alpha(0.75))),
                ),
        );
        if let Some(done) = moving {
            bubble = bubble.child(progress_bar(done, fg));
        }
        if let Some(buttons) = file_id.and_then(|file| file_buttons(model, tell, chat, file)) {
            bubble = bubble.child(buttons);
        }
    } else {
        let parts = parts(&shown);
        let last = parts.len().saturating_sub(1);
        for (index, part) in parts.into_iter().enumerate() {
            if part.quote {
                bubble = bubble.child(quote_block(part.text, fg));
                continue;
            }
            let mut line = text(part.text).size(16.0).color(fg);
            if msg.message_type == MessageType::Action {
                line = line.italic();
            }
            // Put the time on the last line when there's room.
            bubble = match stamp.take() {
                Some(time) if index == last => bubble.child(
                    div()
                        .flex_row()
                        .flex_wrap()
                        .items_end()
                        .gap_x(2.0)
                        .child(div().flex_shrink().min_w(0.0).child(line))
                        .child(time.flex_grow()),
                ),
                kept => {
                    stamp = kept;
                    bubble.child(line)
                }
            };
        }
    }
    if let Some(stamp) = stamp {
        bubble = bubble.child(stamp);
    }
    let id = msg.internal_id;
    if !call {
        let (press, release, right_click) = (
            tell_input(tell, Input::Press(id)),
            tell_input(tell, Input::Release(id)),
            tell_input(tell, Input::MessageMenu(Some(id))),
        );
        bubble = bubble
            .on_mouse_down(move |_| press())
            .on_mouse_up(move |_| release())
            .on_context_menu(move |_| right_click());
    }
    let mut column = div().flex_col().flex_shrink().min_w(0.0).gap(1.0);
    column = if ours {
        column.items_end()
    } else {
        column.items_start()
    };
    column = column.child(bubble);
    match model.ui.message_menu {
        Some(open) if open == id => column = column.child(message_menu(tell, msg)),
        // The menu of another message is open. A tap here closes it.
        Some(_) => {
            column = column.opacity(0.3).on_click({
                let tell = tell.clone();
                move |_| tell(Input::MessageMenu(None))
            });
        }
        None => {}
    }
    let row = div()
        .w_full()
        .flex_row()
        .pt(if run.first { 1.5 } else { 0.0 });
    if ours {
        row.justify_end().pl(OTHER_SIDE / SPACING).child(column)
    } else {
        row.pr(OTHER_SIDE / SPACING).child(column)
    }
}

/// Returns quoted lines with a bar on the side.
fn quote_block(quote: String, fg: Color) -> Div {
    div()
        .flex_row()
        .items_stretch()
        .rounded(6.0)
        .overflow_clip()
        .bg(fg.with_alpha(0.08))
        .child(div().w(3.0).bg(fg.with_alpha(0.5)))
        .child(
            div()
                .px(2.0)
                .py(1.0)
                .flex_shrink()
                .min_w(0.0)
                .child(text(quote).size(14.0).color(fg.with_alpha(0.8))),
        )
}

/// Returns the menu of `msg` with Reply and Copy.
fn message_menu(tell: &Actions, msg: &Message) -> Div {
    let palette = Palette::get();
    let item = |path: &str, label: &str, action: Action| {
        div()
            .h(48.0)
            .w_full()
            .flex_row()
            .items_center()
            .gap(3.0)
            .px(3.0)
            .cursor_pointer()
            .attr("role", "button")
            .attr("aria-label", label)
            .on_click(move |_| action())
            .child(icon(path, 24.0, palette.on_surface_variant))
            .child(text(label.to_owned()).size(14.0).color(palette.on_surface))
    };
    let mut menu = div()
        .min_w(180.0)
        .flex_col()
        .py(2.0)
        .rounded(4.0)
        .bg(palette.surface_container)
        .shadow_md()
        .child(item(
            icons::REPLY,
            "Reply",
            tell_input(tell, Input::Reply(msg.internal_id)),
        ));
    let copied = match &msg.content {
        MessageContent::Text(text) => Some(text.clone()),
        MessageContent::List(items) => Some(items.join(", ")),
        MessageContent::FileTransfer { .. } => None,
    };
    if let Some(copied) = copied {
        let tell = tell.clone();
        menu = menu.child(item(
            icons::COPY,
            "Copy",
            Arc::new(move || {
                clipboard_write(&copied);
                tell(Input::MessageMenu(None));
            }),
        ));
    }
    menu
}

/// Returns the bar over the composer with the message that the draft answers.
fn reply_bar(tell: &Actions, reply: &Reply, width: f32) -> Div {
    let palette = Palette::get();
    div()
        .w(width)
        .h(REPLY_BAR)
        .flex_row()
        .items_center()
        .gap(3.0)
        .pl(5.0)
        .pr(1.0)
        .bg(palette.surface_container_low)
        .child(icon(icons::REPLY, 24.0, palette.primary))
        .child(
            div()
                .flex_col()
                .flex_grow()
                .flex_shrink()
                .min_w(0.0)
                .overflow_clip()
                .child(
                    text(format!("Reply to {}", reply.name))
                        .size(14.0)
                        .medium()
                        .no_wrap()
                        .color(palette.primary),
                )
                .child(
                    text(reply.text.replace('\n', " "))
                        .size(14.0)
                        .no_wrap()
                        .color(palette.on_surface_variant),
                ),
        )
        .child(icon_button(
            icons::X,
            "Don't reply",
            palette.on_surface_variant,
            Some(tell_input(tell, Input::CancelReply)),
        ))
}

/// Mute durations in milliseconds. None mutes until the user unmutes.
const MUTE_CHOICES: [(&str, Option<u64>); 4] = [
    ("For 1 hour", Some(60 * 60 * 1000)),
    ("For 8 hours", Some(8 * 60 * 60 * 1000)),
    ("For 1 week", Some(7 * 24 * 60 * 60 * 1000)),
    ("Always", None),
];

/// Returns the durations of the mute dialog. For a group, a checkbox sets
/// whether mentions still notify.
fn mute_choices(model: &Model, tell: &Actions, window: WindowId) -> Vec<Div> {
    let palette = Palette::get();
    let mut choices: Vec<Div> = MUTE_CHOICES
        .into_iter()
        .map(|(label, duration)| {
            let tell = tell.clone();
            div()
                .w_full()
                .py(3.0)
                .cursor_pointer()
                .attr("role", "button")
                .attr("aria-label", label)
                .on_click(move |_| tell(Input::MuteFor(window, duration)))
                .child(text(label).size(16.0).color(palette.on_surface))
        })
        .collect();
    if is_group(window) {
        let on = model.ui.mute_mentions;
        let label = "Still notify me when mentioned";
        let tell = tell.clone();
        choices.push(
            div()
                .w_full()
                .flex_row()
                .items_center()
                .gap(3.0)
                .pt(2.0)
                .cursor_pointer()
                .attr("role", "checkbox")
                .attr("aria-label", label)
                .attr("aria-checked", if on { "true" } else { "false" })
                .on_click(move |_| tell(Input::Mentions(!on)))
                .child(icon(
                    if on {
                        icons::SQUARE_CHECK
                    } else {
                        icons::SQUARE
                    },
                    24.0,
                    palette.primary,
                ))
                .child(text(label).size(16.0).color(palette.on_surface)),
        );
    }
    choices
}

/// Returns the name of the chat `window`.
fn chat_name(model: &Model, window: WindowId) -> String {
    model
        .domain
        .conversations
        .get(&window)
        .map(|conv| name(model, window, conv))
        .unwrap_or_default()
}

/// Returns `dialog` in the middle of the screen.
fn dialog_view(model: &Model, tell: &Actions, area: Area, dialog: Dialog) -> Div {
    let palette = Palette::get();
    let cancel = button(
        Emphasis::Text,
        "Cancel",
        Some(tell_input(tell, Input::Dismiss)),
    );
    let (heading, content, buttons) = match dialog {
        Dialog::RemoveFriend(friend) => (
            format!("Remove {}?", model.friend_name(&friend)),
            vec![note(
                "Also removes chat history. They can send a new friend request later.",
            )],
            vec![
                cancel,
                button(
                    Emphasis::Text,
                    "Remove",
                    Some(tell_input(tell, Input::RemoveFriend(friend))),
                ),
            ],
        ),
        Dialog::Mute(window) => (
            format!("Mute {}", chat_name(model, window)),
            mute_choices(model, tell, window),
            vec![cancel],
        ),
    };
    let mut card = div()
        .w((area.width - 48.0).min(560.0))
        .flex_col()
        .gap(4.0)
        .p(6.0)
        .rounded(28.0)
        .bg(palette.surface_container_high)
        .child(
            div()
                .attr("role", "heading")
                .child(text(heading).size(24.0).color(palette.on_surface)),
        );
    for part in content {
        card = card.child(part);
    }
    let mut row = div().w_full().flex_row().justify_end().gap(2.0);
    for button in buttons {
        row = row.child(button);
    }
    let card = card.child(row);
    div()
        .absolute()
        .top(0.0)
        .left(0.0)
        .w(area.width)
        .h(area.height)
        .overlay_root()
        .stack_layer()
        .bg(palette.scrim)
        .flex_col()
        .items_center()
        .justify_center()
        .child(card)
}

/// Minimum width of a file bubble. Its buttons need this much.
const FILE_WIDTH: f32 = 220.0;

/// Returns the line under a file's name and the fraction done (0 to 1) of a
/// moving file. `live` is the running transfer. `progress` is the fraction done
/// in the history.
fn file_state(
    live: Option<&FileTransferProgress>,
    size: u64,
    progress: f64,
) -> (String, Option<f32>) {
    let total = format_size(size);
    let Some(live) = live else {
        return if progress >= 1.0 {
            (total, None)
        } else {
            (
                format!("{:.0}% of {total}", progress.clamp(0.0, 1.0) * 100.0),
                None,
            )
        };
    };
    let done = if size == 0 {
        0.0
    } else {
        live.transferred as f32 / size as f32
    };
    match live.status {
        TransferStatus::Canceled => (format!("{total}, cancelled"), None),
        TransferStatus::Active | TransferStatus::Paused if live.transferred == 0 => {
            if live.is_receiving {
                (total, None)
            } else {
                (format!("{total}, waiting"), None)
            }
        }
        TransferStatus::Paused => (
            format!("{} of {total}, paused", format_size(live.transferred)),
            Some(done),
        ),
        TransferStatus::Active => (
            format!("{} of {total}", format_size(live.transferred)),
            Some(done),
        ),
    }
}

/// Returns a tile with the extension of the file `name`, like "JPG".
fn file_tile(name: &str, fg: Color) -> Div {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.chars().take(4).collect::<String>().to_uppercase())
        .filter(|extension| !extension.is_empty())
        .unwrap_or_else(|| "FILE".to_owned());
    div()
        .w(40.0)
        .h(40.0)
        .flex_shrink_0()
        .rounded(8.0)
        .bg(fg.with_alpha(0.15))
        .flex_row()
        .items_center()
        .justify_center()
        .attr("aria-hidden", "true")
        .child(text(extension).size(11.0).medium().no_wrap().color(fg))
}

/// Returns a thin bar that is `done` (0 to 1) full.
fn progress_bar(done: f32, fg: Color) -> Div {
    let done = done.clamp(0.0, 1.0);
    div()
        .w_full()
        .h(4.0)
        .mt(2.0)
        .flex_row()
        .rounded(2.0)
        .overflow_clip()
        .bg(fg.with_alpha(0.2))
        .child(div().h_full().flex_grow_value(done).bg(fg))
        .child(div().h_full().flex_grow_value(1.0 - done))
}

/// Returns the buttons of a file transfer: accept or decline an offer, or
/// cancel a transfer.
fn file_buttons(model: &Model, tell: &Actions, chat: WindowId, file: FileId) -> Option<Div> {
    let WindowId::Friend(friend) = chat else {
        return None;
    };
    let progress = model.domain.file_transfers.get(&file)?;
    let row = div().w_full().flex_row().justify_end().gap(2.0).pt(1.0);
    Some(if progress.is_receiving && progress.transferred == 0 {
        row.child(button(
            Emphasis::Text,
            "Decline",
            Some(tell_input(tell, Input::CancelFile(friend, file))),
        ))
        .child(button(
            Emphasis::Text,
            "Accept",
            Some(tell_input(tell, Input::AcceptFile(friend, file))),
        ))
    } else {
        row.child(button(
            Emphasis::Text,
            "Cancel",
            Some(tell_input(tell, Input::CancelFile(friend, file))),
        ))
    })
}

fn add(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let id = model.domain.tox_id.to_string();
    let mut content = Vec::new();
    if let Some(notice) = &model.ui.notice {
        content.push(problem(notice));
    }
    content.push(section(
        "Their Tox ID",
        vec![
            field("Tox ID", &model.ui.friend_id, tell, Input::AddFriend),
            field(
                "Message (optional)",
                &model.ui.request,
                tell,
                Input::AddFriend,
            ),
            row(vec![button(
                Emphasis::Filled,
                "Send friend request",
                filled(&model.ui.friend_id).then(|| tell_input(tell, Input::AddFriend)),
            )]),
        ],
    ));
    content.push(section(
        "Or give them yours",
        vec![
            key_text(&id),
            row(vec![button(Emphasis::Tonal, "Copy", Some(copy(id)))]),
        ],
    ));
    content.push(section(
        "New group",
        vec![
            field("Name", &model.ui.group_name, tell, Input::CreateGroup),
            row(vec![
                button(
                    Emphasis::Filled,
                    "Start",
                    filled(&model.ui.group_name).then(|| tell_input(tell, Input::CreateGroup)),
                ),
                button(
                    Emphasis::Outlined,
                    "Start a conference",
                    Some(tell_input(tell, Input::CreateConference)),
                ),
            ]),
        ],
    ));
    content.push(section(
        "Join a group",
        vec![
            field("Chat ID", &model.ui.chat_id, tell, Input::JoinGroup),
            field(
                "Password (optional)",
                &model.ui.password,
                tell,
                Input::JoinGroup,
            ),
            row(vec![button(
                Emphasis::Filled,
                "Join",
                filled(&model.ui.chat_id).then(|| tell_input(tell, Input::JoinGroup)),
            )]),
        ],
    ));
    page(model, tell, Screen::Add, "Add", width, height, content)
}

/// Returns true if `field` has text.
fn filled(field: &SharedTextInputData) -> bool {
    !value(field).is_empty()
}

/// Returns `parts` in a row with gaps.
fn row(parts: Vec<Div>) -> Div {
    let mut row = div().flex_row().flex_wrap().items_center().gap(2.0);
    for part in parts {
        row = row.child(part);
    }
    row
}

/// Returns a large centred avatar with a name and lines of text below.
fn identity(picture: Div, name: &str, lines: &[&str]) -> Div {
    let palette = Palette::get();
    let header = div()
        .w_full()
        .flex_col()
        .items_center()
        .gap(2.0)
        .child(picture)
        .child(
            div()
                .attr("role", "heading")
                .child(text(name.to_owned()).size(22.0).color(palette.on_surface)),
        );
    lines
        .iter()
        .fold(header, |header, line| header.child(note(line)))
}

/// Returns the form for the nickname of `friend`.
fn nickname(model: &Model, tell: &Actions, friend: &PublicKey) -> Div {
    let old = model
        .config
        .nicknames
        .get(friend)
        .map_or("", String::as_str);
    let new = value(&model.ui.nickname);
    let save = Input::SaveNickname(*friend);
    section(
        "Nickname",
        vec![
            field("Only you see it", &model.ui.nickname, tell, save.clone()),
            row(vec![button(
                Emphasis::Filled,
                if new.is_empty() && !old.is_empty() {
                    "Use their name"
                } else {
                    "Save"
                },
                (new != old).then(|| tell_input(tell, save)),
            )]),
        ],
    )
}

/// Returns the topic section of `group`. It's a form if we may set the topic.
fn topic(model: &Model, tell: &Actions, group: GroupChatId) -> Div {
    let conv = model.domain.conversations.get(&WindowId::Group(group));
    let old = conv
        .and_then(|conv| conv.topic.as_deref())
        .map_or("", str::trim);
    let content = if can_set_topic(model, group) {
        let set = Input::SetTopic(group);
        vec![
            field("Topic", &model.ui.topic, tell, set.clone()),
            row(vec![button(
                Emphasis::Filled,
                "Set the topic",
                (value(&model.ui.topic) != old).then(|| tell_input(tell, set)),
            )]),
        ]
    } else {
        vec![note(if old.is_empty() { "No topic." } else { old })]
    };
    section("Topic", content)
}

fn info(model: &Model, chat: WindowId, tell: &Actions, width: f32, height: f32) -> Div {
    let conv = model.domain.conversations.get(&chat);
    let name = conv.map(|conv| name(model, chat, conv)).unwrap_or_default();
    let mut content = Vec::new();
    match chat {
        WindowId::Friend(friend) => {
            let key = encode_hex(&friend.0);
            let own_name = model
                .config
                .nicknames
                .contains_key(&friend)
                .then(|| format!("Calls themselves {}", model.friend_own_name(&friend)));
            let subtitle = friend_subtitle(model, &friend);
            let lines: Vec<_> = own_name
                .iter()
                .chain([&subtitle])
                .map(String::as_str)
                .collect();
            content.push(identity(
                chat_avatar(model, chat, &name, 96.0),
                &name,
                &lines,
            ));
            content.push(nickname(model, tell, &friend));
            content.push(notifications(model, tell, chat));
            content.push(section(
                "Public key",
                vec![
                    key_text(&key),
                    row(vec![button(Emphasis::Tonal, "Copy", Some(copy(key)))]),
                ],
            ));
            content.push(section(
                "Remove",
                vec![
                    note(&format!("Remove {name} and chat history from this device.")),
                    row(vec![destructive_button(
                        "Remove friend",
                        Some(tell_input(tell, Input::Ask(Dialog::RemoveFriend(friend)))),
                    )]),
                ],
            ));
        }
        WindowId::Group(_)
        | WindowId::Conference(_)
        | WindowId::Console
        | WindowId::Logs
        | WindowId::Files => {
            content.push(identity(
                chat_avatar(model, chat, &name, 96.0),
                &name,
                &[&conv.map(people).unwrap_or_default()],
            ));
            if let WindowId::Group(group) = chat {
                content.push(topic(model, tell, group));
            }
            let mut members = Vec::new();
            for peer in conv.iter().flat_map(|conv| &conv.peers) {
                members.push(person(
                    avatar(None, Face::Key(&peer.id.0.0), 36.0, Shape::Round, None),
                    &peer.name,
                    None,
                ));
            }
            content.push(section("Members", members));
            content.push(notifications(model, tell, chat));
            let in_chat: Vec<_> = conv
                .iter()
                .flat_map(|conv| &conv.peers)
                .map(|peer| peer.id.0)
                .collect();
            let mut friends: Vec<_> = model
                .domain
                .friends
                .keys()
                .filter(|pk| !in_chat.contains(pk))
                .map(|pk| (model.friend_name(pk), *pk))
                .collect();
            friends.sort();
            if !friends.is_empty() {
                content.push(section(
                    "Invite a friend",
                    friends
                        .into_iter()
                        .map(|(name, pk)| {
                            person(
                                chat_avatar(model, WindowId::Friend(pk), &name, 36.0),
                                &name,
                                Some(button(
                                    Emphasis::Text,
                                    "Invite",
                                    Some(tell_input(tell, Input::Invite(pk))),
                                )),
                            )
                        })
                        .collect(),
                ));
            }
            content.push(row(vec![button(
                Emphasis::Outlined,
                "Leave",
                Some(tell_input(tell, Input::Leave)),
            )]));
        }
    }
    page(
        model,
        tell,
        Screen::Info(chat),
        &name,
        width,
        height,
        content,
    )
}

/// Returns a person row: avatar, name and an optional action.
fn person(picture: Div, name: &str, action: Option<Div>) -> Div {
    let mut row = div()
        .w_full()
        .flex_row()
        .items_center()
        .gap(3.0)
        .child(picture)
        .child(
            div().flex_grow().flex_shrink().min_w(0.0).child(
                text(name.to_owned())
                    .size(16.0)
                    .no_wrap()
                    .color(Palette::get().on_surface),
            ),
        );
    if let Some(action) = action {
        row = row.child(action);
    }
    row
}

fn settings(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let palette = Palette::get();
    let divider = || div().h(1.0).w_full().bg(palette.outline.with_alpha(0.3));
    let mut network = vec![note("Changes reconnect this profile to the Tox network.")];
    for (index, (toggle_of, name, description)) in [
        (
            Toggle::Udp,
            "UDP",
            "Faster. Off: all traffic goes through TCP relays.",
        ),
        (Toggle::Ipv6, "IPv6", "Also connect over IPv6."),
        (
            Toggle::LocalDiscovery,
            "Local discovery",
            "Find Tox users on the same network directly.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            network.push(divider());
        }
        network.push(toggle(
            tell,
            name,
            description,
            toggle_of.get(&model.config),
            Input::Toggle(toggle_of),
        ));
    }
    page(
        model,
        tell,
        Screen::Settings,
        "Settings",
        width,
        height,
        vec![section("Network", network)],
    )
}

fn profile(model: &Model, tell: &Actions, width: f32, height: f32) -> Div {
    let palette = Palette::get();
    let id = model.domain.tox_id.to_string();
    let picture = {
        let tell = tell.clone();
        own_avatar_view(model, 96.0)
            .cursor_pointer()
            .on_click(move |_| pick(tell.clone(), Pick::Avatar))
    };
    let change = {
        let tell = tell.clone();
        Arc::new(move || pick(tell.clone(), Pick::Avatar)) as Action
    };
    // Picture and connection here; name and status in the form below.
    let mut content = vec![
        div()
            .w_full()
            .flex_col()
            .items_center()
            .gap(1.0)
            .child(picture)
            .child(button(
                Emphasis::Text,
                if own_avatar(model).is_some() {
                    "Change picture"
                } else {
                    "Add a picture"
                },
                Some(change),
            ))
            .child(note(match model.domain.self_connection_status {
                Connection::None => "Connecting to the Tox network…",
                Connection::Tcp => "Online through a TCP relay",
                Connection::Udp => "Online",
            })),
    ];
    if let Some(notice) = &model.ui.notice {
        content.push(problem(notice));
    }
    let statuses = [
        (UserStatus::None, "Online"),
        (UserStatus::Away, "Away"),
        (UserStatus::Busy, "Busy"),
    ];
    let mut segments = div()
        .w_full()
        .h(40.0)
        .flex_row()
        .rounded(20.0)
        .border(1.0, palette.outline)
        .overflow_clip();
    for (index, (status, label)) in statuses.into_iter().enumerate() {
        let selected = model.domain.self_status_type == status;
        let mut segment = div()
            .flex_1()
            .h_full()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(1.5)
            .cursor_pointer()
            .attr("role", "radio")
            .attr("aria-label", label)
            .attr("aria-checked", if selected { "true" } else { "false" })
            .on_click({
                let tell = tell.clone();
                move |_| tell(Input::Status(status))
            });
        if index > 0 {
            segment = segment.border_left(1.0, palette.outline);
        }
        let fg = if selected {
            segment = segment.bg(palette.secondary_container).child(icon(
                icons::CHECK,
                18.0,
                palette.on_secondary_container,
            ));
            palette.on_secondary_container
        } else {
            palette.on_surface
        };
        segments = segments.child(segment.child(text(label).size(14.0).medium().color(fg)));
    }
    content.push(section(
        "Name and status",
        vec![
            field("Name", &model.ui.name, tell, Input::SaveProfile),
            field("Status message", &model.ui.status, tell, Input::SaveProfile),
            row(vec![button(
                Emphasis::Filled,
                "Save",
                (value(&model.ui.name) != model.domain.self_name
                    || value(&model.ui.status) != model.domain.self_status_message)
                    .then(|| tell_input(tell, Input::SaveProfile)),
            )]),
            segments,
        ],
    ));
    content.push(section(
        "My Tox ID",
        vec![
            note("Friends add you with this. It's safe to share."),
            div()
                .w_full()
                .flex_row()
                .justify_center()
                .child(qr_code(&format!("tox:{id}"), 220.0)),
            key_text(&id),
            row(vec![button(
                Emphasis::Tonal,
                "Copy",
                Some(copy(id.clone())),
            )]),
        ],
    ));
    content.push(section("Devices", devices(model, tell)));
    page(model, tell, Screen::Profile, "Me", width, height, content)
}

/// Returns the devices of the account, with the forms that link this profile
/// to an account or add a device to it.
fn devices(model: &Model, tell: &Actions) -> Vec<Div> {
    let palette = Palette::get();
    let mut parts = Vec::new();
    match model.config.home {
        Some(home) => {
            parts.push(note(&format!(
                "This device shares the account of {}.",
                model.friend_name(&home)
            )));
        }
        None => {
            parts.push(field(
                "Link to an account, with a link from its home",
                &model.ui.link,
                tell,
                Input::Link,
            ));
            parts.push(row(vec![
                button(
                    Emphasis::Filled,
                    "Link",
                    Some(tell_input(tell, Input::Link)),
                ),
                button(
                    Emphasis::Tonal,
                    "Add a device",
                    Some(tell_input(tell, Input::Pair)),
                ),
            ]));
            if let Some(link) = &model.ui.pair_link {
                parts.push(note("Open this link on the new device."));
                parts.push(key_text(link));
                parts.push(row(vec![button(
                    Emphasis::Tonal,
                    "Copy",
                    Some(copy(link.clone())),
                )]));
            }
        }
    }
    for device in devices::list(model) {
        let role = match (device.home, device.this) {
            (true, true) => "Home, this one",
            (true, false) => "Home",
            (false, true) => "This one",
            (false, false) => "",
        };
        let when = devices::when(model, device.online);
        let line = if role.is_empty() {
            when
        } else {
            format!("{role} · {when}")
        };
        let mut device_row = div()
            .w_full()
            .flex_row()
            .items_center()
            .gap(3.0)
            .child(icon(icons::SMARTPHONE, 24.0, palette.on_surface_variant))
            .child(
                div()
                    .flex_col()
                    .flex_grow()
                    .flex_shrink()
                    .min_w(0.0)
                    .child(text(device.what()).size(16.0).color(palette.on_surface))
                    .child(text(line).size(12.0).color(palette.on_surface_variant)),
            );
        // Only the home removes devices. It can't remove itself.
        if model.config.home.is_none() && !device.home {
            device_row = device_row.child(button(
                Emphasis::Text,
                "Remove",
                Some(tell_input(tell, Input::RemoveDevice(device.key))),
            ));
        }
        parts.push(device_row);
    }
    parts
}

/// Returns `content` as a QR code, `side` pixels wide, black on white with a
/// quiet border so that phones can scan it from a screen.
fn qr_code(content: &str, side: f32) -> Div {
    let Ok(code) = qrcode::QrCode::new(content.as_bytes()) else {
        return div();
    };
    let modules = code.width();
    let dark: Vec<bool> = code
        .to_colors()
        .into_iter()
        .map(|colour| colour == qrcode::Color::Dark)
        .collect();
    // The quiet border is 2 modules on each side.
    let cells = modules + 4;
    div().w(side).h(side).attr("aria-hidden", "true").child(
        canvas(move |ctx: &mut dyn DrawContext, bounds: CanvasBounds| {
            let cell = bounds.width.min(bounds.height) / cells as f32;
            ctx.fill_rect(
                Rect::new(0.0, 0.0, bounds.width, bounds.height),
                CornerRadius::default(),
                Brush::Solid(Color::WHITE),
            );
            for (index, _) in dark.iter().enumerate().filter(|(_, dark)| **dark) {
                let (y, x) = (index / modules + 2, index % modules + 2);
                ctx.fill_rect(
                    Rect::new(x as f32 * cell, y as f32 * cell, cell, cell),
                    CornerRadius::default(),
                    Brush::Solid(Color::BLACK),
                );
            }
        })
        .w(side)
        .h(side),
    )
}

/// Returns `id` in groups of 4.
fn grouped(id: &str) -> String {
    id.as_bytes()
        .chunks(4)
        .filter_map(|group| std::str::from_utf8(group).ok())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Shows that calls have no `what`, e.g. no microphone.
pub fn no_device(actions: &Actions, what: &str) {
    actions(Input::Notice(format!("There's no {what} for calls.")));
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
    let text = unquoted(&content(&msg.content));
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
