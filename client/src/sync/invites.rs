//! Chat invites of the account, for devices to answer. If a device accepts,
//! toxxi joins through the inviting friend and records the result.

use crate::view::View;
use toxcore::tox::Connection;

use crate::model::{Model, WindowId};
use crate::msg::{Cmd, ToxAction};

use super::account::InviteStatus;
use toxcore::types::GroupChatId;

use super::event::{ChatId, ChatKind, Content, EventId};

fn record<V: View>(model: &mut Model<V>, content: Content) -> Vec<Cmd> {
    model.record_in_account(vec![content])
}

/// Answers an invite here, the way a device does. On a linked profile, the home
/// joins.
pub fn answer<V: View>(
    model: &mut Model<V>,
    invite: EventId,
    join: bool,
    password: Option<String>,
) -> Vec<Cmd> {
    let mut cmds = record(
        model,
        Content::AnswerInvite {
            invite,
            join,
            password,
        },
    );
    if model.config.home.is_none() {
        cmds.extend(self::join(model));
    }
    cmds
}

/// Accepts queued chat invites through the inviting friend and clears
/// settled invites from pending items.
pub fn join<V: View>(model: &mut Model<V>) -> Vec<Cmd> {
    let online = |model: &Model<V>, friend| {
        model
            .domain
            .friends
            .get(friend)
            .is_some_and(|info| info.connection != Connection::None)
    };
    let ready: Vec<_> = model
        .account
        .invites
        .iter()
        .filter(|(id, invite)| {
            invite.status == InviteStatus::Joining
                && !model.session.joining.contains(id)
                && (invite.chat.is_some() || online(model, &invite.from))
        })
        .map(|(id, invite)| (*id, invite.clone()))
        .collect();
    let mut cmds = Vec::new();
    for (id, invite) in ready {
        let action = match (invite.kind, invite.chat) {
            // Tox only takes an invite once. While the home is in the chat, we
            // can still join with an invite that reached it. Once the home
            // leaves, the invite is spent.
            (_, Some(chat)) => {
                let here = model.domain.conversations.contains_key(&chat.into());
                cmds.extend(settle(model, id, here.then_some(chat)));
                continue;
            }
            (ChatKind::Group, None) => ToxAction::AcceptGroupInvite {
                friend: invite.from,
                invite: invite.invite,
                password: invite.password,
                recorded: Some(id),
            },
            (ChatKind::Conference, None) => ToxAction::JoinConference {
                friend: invite.from,
                cookie: invite.invite,
                recorded: Some(id),
            },
            (ChatKind::Unknown { .. }, None) => {
                cmds.extend(settle(model, id, None));
                continue;
            }
        };
        model.session.joining.insert(id);
        cmds.push(Cmd::Tox(action));
    }
    // Tox can send a new invite with the bytes of a spent invite.
    let invites = &model.account.invites;
    let any = |from, data: &[u8], open| {
        invites
            .values()
            .any(|invite| invite.from == from && invite.invite == data && invite.is_open() == open)
    };
    model.domain.pending_items.retain(|item| {
        item.invite()
            .is_none_or(|(from, _, _, data)| any(from, &data, true) || !any(from, &data, false))
    });
    cmds
}

/// Records how joining the chat of `invite` went.
fn settle<V: View>(model: &mut Model<V>, invite: EventId, chat: Option<ChatId>) -> Vec<Cmd> {
    if let Some(ChatId::Group(group)) = chat {
        model.session.group_invites.insert(group, invite);
    }
    record(
        model,
        Content::InviteJoined {
            invite,
            chat,
            needs_password: false,
        },
    )
}

/// Handles the result of joining the chat of `invite`. `chat` is None if Tox
/// failed to join.
pub fn joined<V: View>(model: &mut Model<V>, invite: EventId, chat: Option<ChatId>) -> Vec<Cmd> {
    model.session.joining.remove(&invite);
    let mut cmds = settle(model, invite, chat);
    cmds.extend(join(model));
    cmds
}

/// The group refused the home after it joined from an invite, because the
/// password was missing or wrong if `needs_password`. We leave the group, and
/// the invite is spent, because Tox only takes an invite once.
pub fn refused<V: View>(
    model: &mut Model<V>,
    group: GroupChatId,
    needs_password: bool,
) -> Vec<Cmd> {
    let Some(invite) = model.session.group_invites.remove(&group) else {
        return Vec::new();
    };
    let mut cmds = model.close_window(WindowId::Group(group));
    cmds.extend(record(
        model,
        Content::InviteJoined {
            invite,
            chat: None,
            needs_password,
        },
    ));
    cmds
}
