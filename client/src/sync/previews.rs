//! Builds the previews in pushes. Some phones can't start the client for a push,
//! so the push itself has to contain the messages.

use toxcore::types::MessageType;

use super::event::{Content, Event, EventId, GraphId};
use super::history::{self, graph_of};
use super::mute;
use super::preview::{Line, Preview};
use super::store::EventStore;
use super::wake::Push;
use crate::model::{Model, WindowId};
use crate::quote::unquoted;
use crate::text;
use crate::view::View;

/// Returns a preview of the events in `push`.
pub fn of<V: View>(model: &Model<V>, push: &Push) -> Option<Preview> {
    let window = model.window_of(&push.chat);
    let friend = matches!(window, Some(WindowId::Friend(_)));
    let chat = match window {
        // Nicknames are different on each device.
        Some(WindowId::Friend(pk)) => model.friend_own_name(&pk),
        Some(chat) => model.window_name(chat),
        None => String::new(),
    };
    Some(Preview {
        account: model.domain.self_public_key(),
        graph: push.chat,
        event: *push.events.last()?,
        chat,
        lines: push
            .events
            .iter()
            .filter_map(|id| line(&model.events, id, friend))
            .collect(),
        unread: unread(model),
    })
}

/// Returns the line for the event `id`. In the chat with a friend, lines have no
/// sender.
fn line(events: &EventStore, id: &EventId, friend: bool) -> Option<Line> {
    let event = events.get(id)?;
    let line = |sender: &str, text: String| Line {
        kind: event.content.kind(),
        sender: if friend {
            String::new()
        } else {
            sender.to_owned()
        },
        text,
        time: event.time,
        video: false,
    };
    Some(match &event.content {
        Content::Received {
            sender,
            message,
            kind,
            ..
        }
        | Content::ReceivedPrivately {
            sender,
            message,
            kind,
            ..
        } => {
            let text = unquoted(&text::of(message));
            match kind {
                MessageType::Normal => line(sender, text),
                MessageType::Action => line("", format!("* {sender} {text}")),
            }
        }
        Content::File { sender, name, .. } => line(sender, name.clone()),
        Content::Call { video, .. } => Line {
            video: *video,
            ..line("", String::new())
        },
        Content::CallEnded { call, .. } => {
            let Event {
                time,
                content: Content::Call { video, .. },
                ..
            } = events.get(call)?
            else {
                return None;
            };
            Line {
                time: *time,
                video: *video,
                ..line("", String::new())
            }
        }
        Content::FriendRequest { message, .. } => line("", message.clone()),
        Content::ChatInvite { name, .. } => line("", name.clone()),
        Content::Send { .. }
        | Content::Sent { .. }
        | Content::Delivered { .. }
        | Content::Notice { .. }
        | Content::FileEnded { .. }
        | Content::FileAnswered { .. }
        | Content::SendPrivately { .. }
        | Content::PeerJoined { .. }
        | Content::PeerLeft { .. }
        | Content::PeerRenamed { .. }
        | Content::TopicSet { .. }
        | Content::TitleSet { .. }
        | Content::Moderated { .. }
        | Content::Refused { .. }
        | Content::WantFriend { .. }
        | Content::UnwantFriend { .. }
        | Content::ReadUpTo { .. }
        | Content::MergeChat { .. }
        | Content::RelayBot { .. }
        | Content::Fact { .. }
        | Content::Want { .. }
        | Content::AnswerInvite { .. }
        | Content::InviteJoined { .. }
        | Content::Setting { .. }
        | Content::ClearSetting { .. }
        | Content::Device { .. }
        | Content::DeviceGone { .. }
        | Content::NewChat { .. }
        | Content::JoinChat { .. }
        | Content::InviteToChat { .. }
        | Content::ChatJoined { .. }
        | Content::PushEndpoint { .. }
        | Content::DeviceInfo { .. }
        | Content::Unknown { .. } => return None,
    })
}

/// Returns the number of unread messages in all chats that aren't muted. We
/// can't ask the view, because it counts nothing for the chat on screen.
fn unread<V: View>(model: &Model<V>) -> u64 {
    let me = model.domain.self_public_key();
    let now = model.time_provider.now_local().timestamp_millis();
    let now = u64::try_from(now).unwrap_or(0);
    model
        .domain
        .conversations
        .keys()
        .filter(|window| mute::active(model, **window, now).is_none())
        .filter_map(|window| graph_of(&me, *window))
        .map(|graph| unread_in(model, &graph))
        .sum()
}

fn unread_in<V: View>(model: &Model<V>, graph: &GraphId) -> u64 {
    history::unread(&model.events, graph, model.read_rank(graph))
        .map(|event| u64::from(history::is_news(&model.events, &event.content)))
        .sum()
}
