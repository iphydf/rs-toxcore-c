//! Material style parts for the screens.

use crate::identicon::{Identicon, ROWS, hsl};
use crate::screens::Input;
use crate::theme::Palette;
use crate::ui::Actions;
use blinc_core::Color;
use blinc_layout::accessibility::{AccessibilityRole, AccessibilitySemantics};
use blinc_layout::prelude::*;
use blinc_layout::widgets::text_input::{SharedTextInputData, TextInput, text_input};
use std::path::PathBuf;
use std::sync::Arc;

/// The height of a bar at the top of a screen.
pub const BAR: f32 = 64.0;

/// The side of an icon button, which is also the space it takes to tap.
const ICON_BUTTON: f32 = 48.0;

/// The opacity of a control that can't be used now.
const DISABLED: f32 = 0.38;

/// Something to do when the user taps.
pub type Action = Arc<dyn Fn() + Send + Sync>;

/// Returns the action that tells the update loop `input`.
pub fn tell_input(tell: &Actions, input: Input) -> Action {
    let tell = tell.clone();
    Arc::new(move || tell(input.clone()))
}

/// Returns the Lucide icon `path` in a `size` pixel square.
pub fn icon(path: &str, size: f32, colour: Color) -> Svg {
    svg(blinc_icons::to_svg(path, size))
        .size(size, size)
        .color(colour)
}

/// Makes `div` a button named `label` that does `action`, or a disabled one
/// without an action.
fn tappable(div: Div, label: &str, action: Option<Action>) -> Div {
    let enabled = action.is_some();
    let div = clickable(div, label, action);
    if enabled { div } else { div.opacity(DISABLED) }
}

/// Makes `div` a button that a screen reader reads as `label`. It does
/// `action`, or nothing if there is none. The caller draws the disabled look.
fn clickable(div: Div, label: &str, action: Option<Action>) -> Div {
    let div = div.attr("role", "button").attr("aria-label", label);
    match action {
        Some(action) => div.cursor_pointer().on_click(move |_| action()),
        None => div.attr("aria-disabled", "true"),
    }
}

/// Returns a round button with the icon `path`. A screen reader reads `label`.
pub fn icon_button(path: &str, label: &str, colour: Color, action: Option<Action>) -> Div {
    tappable(
        div()
            .w(ICON_BUTTON)
            .h(ICON_BUTTON)
            .rounded(ICON_BUTTON / 2.0)
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .child(icon(path, 24.0, colour)),
        label,
        action,
    )
}

/// Returns a button with the icon `path` on a filled circle, e.g. to send.
pub fn filled_icon_button(path: &str, label: &str, action: Option<Action>) -> Div {
    let palette = Palette::get();
    let side = 52.0;
    let (bg, fg) = if action.is_some() {
        (palette.primary, palette.on_primary)
    } else {
        (
            palette.on_surface.with_alpha(0.12),
            palette.on_surface.with_alpha(DISABLED),
        )
    };
    let button = div()
        .w(side)
        .h(side)
        .rounded(side / 2.0)
        .flex_shrink_0()
        .bg(bg)
        .items_center()
        .justify_center()
        .child(icon(path, 24.0, fg));
    clickable(button, label, action)
}

/// The kinds of Material buttons, from the most to the least emphasis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emphasis {
    Filled,
    Tonal,
    Outlined,
    Text,
}

/// Returns a button with `label` that does `action`. Without an action, the
/// button is disabled.
pub fn button(emphasis: Emphasis, label: &str, action: Option<Action>) -> Div {
    let palette = Palette::get();
    let (bg, fg) = match (emphasis, action.is_some()) {
        (Emphasis::Filled, true) => (Some(palette.primary), palette.on_primary),
        (Emphasis::Tonal, true) => (
            Some(palette.secondary_container),
            palette.on_secondary_container,
        ),
        (Emphasis::Outlined | Emphasis::Text, true) => (None, palette.primary),
        (Emphasis::Filled | Emphasis::Tonal, false) => (
            Some(palette.on_surface.with_alpha(0.12)),
            palette.on_surface.with_alpha(DISABLED),
        ),
        (Emphasis::Outlined | Emphasis::Text, false) => {
            (None, palette.on_surface.with_alpha(DISABLED))
        }
    };
    let mut button = div()
        .h(40.0)
        .px(if emphasis == Emphasis::Text { 3.0 } else { 6.0 })
        .rounded(20.0)
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .justify_center()
        .child(
            text(label.to_owned())
                .size(14.0)
                .medium()
                .no_wrap()
                .color(fg),
        );
    if let Some(bg) = bg {
        button = button.bg(bg);
    }
    if emphasis == Emphasis::Outlined {
        let border = if action.is_some() {
            palette.outline
        } else {
            palette.on_surface.with_alpha(0.12)
        };
        button = button.border(1.0, border);
    }
    clickable(button, label, action)
}

/// Returns an outlined button for an action that deletes something.
pub fn destructive_button(label: &str, action: Option<Action>) -> Div {
    let palette = Palette::get();
    let button = div()
        .h(40.0)
        .px(6.0)
        .rounded(20.0)
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .justify_center()
        .border(1.0, palette.outline)
        .child(
            text(label.to_owned())
                .size(14.0)
                .medium()
                .no_wrap()
                .color(palette.error),
        );
    tappable(button, label, action)
}

/// Returns the bar at the top of a screen: `leading`, e.g. a Back button, then
/// `title`, then the `actions` on the right.
pub fn top_bar(width: f32, leading: Option<Div>, title: Div, actions: Vec<Div>) -> Div {
    let mut bar = div()
        .w(width)
        .h(BAR)
        .flex_row()
        .items_center()
        .gap(1.0)
        .px(1.0)
        .bg(Palette::get().surface);
    match leading {
        Some(leading) => bar = bar.child(leading),
        None => bar = bar.child(div().w(12.0)),
    }
    bar = bar.child(
        div()
            .flex_grow()
            .flex_shrink()
            .min_w(0.0)
            .overflow_clip()
            .child(title),
    );
    for action in actions {
        bar = bar.child(action);
    }
    bar
}

/// Returns the title of a bar, a heading for screen readers.
pub fn title(content: &str) -> Div {
    div().attr("role", "heading").child(
        text(content.to_owned())
            .size(22.0)
            .no_wrap()
            .color(Palette::get().on_surface),
    )
}

/// The face to draw when there's no picture.
#[derive(Debug, Clone, Copy)]
pub enum Face<'a> {
    /// The picture of a key.
    Key(&'a [u8]),
    /// The first letter of a name.
    Letter(&'a str),
}

/// The shape of an avatar: friends are round, groups are rounded squares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Round,
    Square,
}

/// Returns an avatar `side` pixels wide. It shows `picture` if there is one,
/// and `face` otherwise. A `presence` colour adds a dot in the corner.
pub fn avatar(
    picture: Option<PathBuf>,
    face: Face,
    side: f32,
    shape: Shape,
    presence: Option<Color>,
) -> Div {
    let radius = match shape {
        Shape::Round => side / 2.0,
        Shape::Square => side * 0.3,
    };
    let inner = match (picture, face) {
        (Some(picture), _) => div().child(
            img(picture.to_string_lossy().into_owned())
                .size(side, side)
                .cover()
                .rounded(radius),
        ),
        (None, Face::Key(key)) => identicon(&Identicon::of(key), side),
        (None, Face::Letter(name)) => {
            let hue = name.chars().map(u32::from).fold(0u32, u32::wrapping_add) % 360;
            div()
                .bg(hsl(hue as f32, 0.45, 0.5))
                .items_center()
                .justify_center()
                .child(
                    text(
                        name.chars()
                            .next()
                            .map_or_else(|| "?".to_owned(), |c| c.to_uppercase().collect()),
                    )
                    .size(side * 0.42)
                    .semibold()
                    .color(Color::WHITE),
                )
        }
    };
    let mut avatar = div()
        .w(side)
        .h(side)
        .relative()
        .flex_shrink_0()
        .child(inner.w(side).h(side).rounded(radius).overflow_clip());
    if let Some(colour) = presence {
        let dot = (side * 0.3).round();
        avatar = avatar.child(
            div()
                .absolute()
                .right(-1.0)
                .bottom(-1.0)
                .w(dot)
                .h(dot)
                .rounded(dot / 2.0)
                .bg(colour)
                .border(2.0, Palette::get().surface),
        );
    }
    avatar.attr("aria-hidden", "true")
}

/// Returns `identicon` as blocks in a square `side` pixels wide.
fn identicon(identicon: &Identicon, side: f32) -> Div {
    let block = side / ROWS as f32;
    let mut grid = div().flex_col();
    for row in &identicon.blocks {
        let mut line = div().flex_row();
        for &colour in row {
            line = line.child(div().w(block).h(block).bg(identicon.colours[colour]));
        }
        grid = grid.child(line);
    }
    grid
}

/// Returns the number of unread messages on a badge, grey for a muted chat.
pub fn badge(count: usize, muted: bool) -> Div {
    let palette = Palette::get();
    let (bg, fg) = if muted {
        (palette.outline, palette.surface)
    } else {
        (palette.primary, palette.on_primary)
    };
    div()
        .min_w(20.0)
        .h(20.0)
        .px(1.5)
        .rounded(10.0)
        .bg(bg)
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(text(count.to_string()).size(11.0).medium().color(fg))
}

/// Returns a page section: a card with `title` above `content`.
pub fn section(title: &str, content: Vec<Div>) -> Div {
    let palette = Palette::get();
    let mut card = div()
        .w_full()
        .flex_col()
        .gap(3.0)
        .p(4.0)
        .rounded(12.0)
        .bg(palette.surface_container_low)
        .child(
            div().attr("role", "heading").child(
                text(title.to_owned())
                    .size(14.0)
                    .medium()
                    .color(palette.primary),
            ),
        );
    for part in content {
        card = card.child(part);
    }
    card
}

/// Returns a line of text that matters less than the text around it.
pub fn note(content: &str) -> Div {
    div().child(
        text(content.to_owned())
            .size(14.0)
            .color(Palette::get().on_surface_variant),
    )
}

/// Returns a problem to show, e.g. after a bad Tox ID.
pub fn problem(content: &str) -> Div {
    div().attr("role", "alert").child(
        text(content.to_owned())
            .size(14.0)
            .color(Palette::get().error),
    )
}

/// Returns a setting that is on or off: a `title` and a `description` with a
/// switch. Tapping anywhere on it tells `input`.
pub fn toggle(tell: &Actions, title: &str, description: &str, on: bool, input: Input) -> Div {
    let palette = Palette::get();
    let (track, thumb, thumb_side) = if on {
        (palette.primary, palette.on_primary, 24.0)
    } else {
        (palette.surface_container_highest, palette.outline, 16.0)
    };
    let mut switch = div()
        .w(52.0)
        .h(32.0)
        .rounded(16.0)
        .bg(track)
        .flex_row()
        .items_center()
        .px(if on { 1.0 } else { 1.5 })
        .flex_shrink_0()
        .child(
            div()
                .w(thumb_side)
                .h(thumb_side)
                .rounded(thumb_side / 2.0)
                .bg(thumb),
        );
    switch = if on {
        switch.justify_end()
    } else {
        switch.border(2.0, palette.outline).justify_start()
    };
    let tell = tell.clone();
    div()
        .w_full()
        .flex_row()
        .items_center()
        .gap(4.0)
        .py(1.0)
        .cursor_pointer()
        .attr("role", "switch")
        .attr("aria-label", title)
        .attr("aria-description", description)
        .attr("aria-checked", if on { "true" } else { "false" })
        .on_click(move |_| tell(input.clone()))
        .child(
            div()
                .flex_col()
                .flex_grow()
                .flex_shrink()
                .min_w(0.0)
                .gap(0.5)
                .child(text(title.to_owned()).size(16.0).color(palette.on_surface))
                .child(
                    text(description.to_owned())
                        .size(12.0)
                        .color(palette.on_surface_variant),
                ),
        )
        .child(switch)
}

/// Returns a text field with `label` above it. Enter in the field tells
/// `submit`. Screen readers read the label as the name of the field.
pub fn field(label: &str, data: &SharedTextInputData, tell: &Actions, submit: Input) -> Div {
    let palette = Palette::get();
    let edited = tell.clone();
    let tell = tell.clone();
    div()
        .w_full()
        .flex_col()
        .gap(1.0)
        .child(
            div().attr("aria-hidden", "true").child(
                text(label.to_owned())
                    .size(12.0)
                    .color(palette.on_surface_variant),
            ),
        )
        .child(
            input(data)
                .w_full()
                .rounded(4.0)
                .accessibility_label(label.to_owned())
                .on_change(move |_| edited(Input::Edited))
                .on_submit(move |_| tell(submit.clone())),
        )
}

/// Returns a text input with the colours of the palette.
pub fn input(data: &SharedTextInputData) -> TextInput {
    let palette = Palette::get();
    text_input(data)
        .text_size(16.0)
        .border(1.0, palette.outline)
        .idle_border_color(palette.outline)
        .idle_bg_color(palette.surface)
}

/// Returns a key or a Tox ID in groups of 4, so that people can read it out
/// and compare it.
pub fn key_text(key: &str) -> Div {
    let groups: Vec<&str> = key
        .as_bytes()
        .chunks(4)
        .filter_map(|group| std::str::from_utf8(group).ok())
        .collect();
    div()
        .accessibility(AccessibilitySemantics::new(AccessibilityRole::Text))
        .attr("aria-label", key)
        .child(
            text(groups.join(" "))
                .size(14.0)
                .monospace()
                .color(Palette::get().on_surface),
        )
}
