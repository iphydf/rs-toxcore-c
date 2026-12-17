//! Muted chats. A mute is an account setting, so every device of the account
//! follows it.

use tox_proto::Variant;
use tox_sync::setting::{Mute, Scope, Setting};

use super::event::{Content, Event, EventId};
use super::history::graph_of;
use super::wake::Priority;
use crate::model::{Model, WindowId};
use crate::msg::Cmd;
use crate::text;
use crate::view::View;

/// Returns the scope of the settings of the chat `window`.
fn scope<V: View>(model: &Model<V>, window: WindowId) -> Option<Scope> {
    graph_of(&model.domain.self_public_key(), window).map(Scope::Conversation)
}

/// Returns the mute of `window` if it's on at `now` (ms since the Unix epoch).
pub fn active<V: View>(model: &Model<V>, window: WindowId, now: u64) -> Option<&Mute> {
    let mute = model.account.setting::<Mute>(&scope(model, window)?)?;
    mute.until.is_none_or(|until| until > now).then_some(mute)
}

/// Returns true if a new message with `text` in `window` notifies at `now`.
pub fn notifies<V: View>(model: &Model<V>, window: WindowId, now: u64, text: &str) -> bool {
    active(model, window, now)
        .is_none_or(|mute| mute.mentions && model.should_highlight(window, text))
}

/// Returns how much the user wants to hear about the new event `id`.
pub fn priority<V: View>(model: &Model<V>, id: &EventId) -> Priority {
    let Some(Event { graph, content, .. }) = model.events.get(id) else {
        return Priority::Muted;
    };
    let window = if let Content::ChatInvite { from, .. } = content {
        Some(WindowId::Friend(*from))
    } else {
        model.window_of(graph)
    };
    // Friend requests don't belong to a chat.
    let Some(window) = window else {
        return Priority::Group;
    };
    let now = model.time_provider.now_local().timestamp_millis();
    let mute = active(model, window, u64::try_from(now).unwrap_or(0));
    if mute.is_some_and(|mute| !mute.mentions || !mentions(model, window, content)) {
        Priority::Muted
    } else if matches!(window, WindowId::Friend(_)) {
        Priority::Friend
    } else {
        Priority::Group
    }
}

/// Returns true if `content` mentions the user. Private messages always do.
fn mentions<V: View>(model: &Model<V>, window: WindowId, content: &Content) -> bool {
    matches!(content, Content::ReceivedPrivately { .. })
        || matches!(content, Content::Received { message, .. }
            if model.should_highlight(window, &text::of(message)))
}

/// Sets the mute of `window`. None unmutes `window`.
pub fn set<V: View>(model: &mut Model<V>, window: WindowId, mute: Option<Mute>) -> Vec<Cmd> {
    let Some(scope) = scope(model, window) else {
        return Vec::new();
    };
    let content = match mute {
        Some(mute) => Content::Setting {
            scope,
            setting: Setting::Mute(mute).into(),
        },
        None => Content::ClearSetting {
            scope,
            kind: u32::from(Mute::KIND),
        },
    };
    model.record_in_account(vec![content])
}

/// Sets whether the mute of `window` lets messages that mention us notify.
pub fn set_mentions<V: View>(model: &mut Model<V>, window: WindowId, mentions: bool) -> Vec<Cmd> {
    let Some(scope) = scope(model, window) else {
        return Vec::new();
    };
    let Some(setting) = model
        .account
        .edit::<Mute>(&scope, |mute| mute.mentions = mentions)
    else {
        return Vec::new();
    };
    model.record_in_account(vec![Content::Setting { scope, setting }])
}
