//! Account calls with friends, taken by the devices. toxxi rings the devices
//! and connects the device that answers or calls. It also keeps the call
//! history.

use std::collections::HashSet;

use toxcore::types::PublicKey;

use crate::model::{ConsoleMessageType, Model};
use crate::msg::{Cmd, ToxAction};

use super::event::{Content, EventId, GraphId};
use super::fact::CallState;
use super::protocol::CallAction;

#[derive(Debug, Clone)]
pub struct Call {
    /// The Call event that started it.
    pub started: EventId,
    pub incoming: bool,
    pub video: bool,
    /// Device that answered or placed the call. None before that.
    pub device: Option<PublicKey>,
    /// When it connected, in ms.
    pub connected_at: Option<i64>,
}

impl Call {
    pub fn state(&self) -> CallState {
        match self.device {
            Some(_) => CallState::Answered,
            None => CallState::Ringing { video: self.video },
        }
    }
}

fn now(model: &Model) -> i64 {
    model.time_provider.now_local().timestamp_millis()
}

fn record(model: &mut Model, friend: PublicKey, content: Content) -> (EventId, Vec<Cmd>) {
    let me = model.domain.self_public_key();
    let time = now(model);
    let (id, bytes) = model
        .events
        .create(GraphId::friend(&me, &friend), me, time, content);
    (id, model.persist(vec![bytes]))
}

fn name(model: &Model, friend: &PublicKey) -> String {
    model
        .domain
        .friends
        .get(friend)
        .map_or_else(|| friend.to_string(), |info| info.name.clone())
}

/// Handles a friend calling the account. The call rings on the devices, unless
/// another call is going on: then we decline it, and it's missed.
pub fn ringing(model: &mut Model, friend: PublicKey, video: bool) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    // Devices don't call the account. The account calls them.
    if super::is_device(&model.config, &friend) {
        cmds.push(Cmd::Tox(ToxAction::CallHangUp(friend)));
        return cmds;
    }
    let sender = name(model, &friend);
    let (started, recorded) = record(
        model,
        friend,
        Content::Call {
            sender: sender.clone(),
            incoming: true,
            video,
        },
    );
    cmds.extend(recorded);
    if !model.session.calls.is_empty() {
        cmds.push(Cmd::Tox(ToxAction::CallHangUp(friend)));
        cmds.extend(
            record(
                model,
                friend,
                Content::CallEnded {
                    call: started,
                    duration: None,
                    declined: false,
                },
            )
            .1,
        );
        return cmds;
    }
    model.session.calls.insert(
        friend,
        Call {
            started,
            incoming: true,
            video,
            device: None,
            connected_at: None,
        },
    );
    model.add_console_message(ConsoleMessageType::Info, format!("{sender} is calling"));
    cmds.extend(super::facts::push_live(model));
    cmds
}

/// Carries out a device request for the call with `friend`.
pub fn control(
    model: &mut Model,
    device: PublicKey,
    friend: PublicKey,
    action: CallAction,
) -> Vec<Cmd> {
    match action {
        CallAction::Connect { video } => connect(model, device, friend, video),
        CallAction::HangUp => match model.session.calls.get(&friend) {
            Some(call) if call.device.is_none_or(|d| d == device) => {
                let mut cmds = vec![Cmd::Tox(ToxAction::CallHangUp(friend))];
                cmds.extend(end(model, friend, true));
                cmds
            }
            _ => Vec::new(),
        },
        CallAction::Unknown { .. } => Vec::new(),
    }
}

/// Answers the ringing call from the friend, or places a call if there is none.
fn connect(model: &mut Model, device: PublicKey, friend: PublicKey, video: bool) -> Vec<Cmd> {
    if !model.domain.friends.contains_key(&friend) || super::is_device(&model.config, &friend) {
        return Vec::new();
    }
    let mut cmds = Vec::new();
    let busy = !model.session.calls.is_empty();
    match model.session.calls.get_mut(&friend) {
        Some(call) if call.device.is_none() => call.device = Some(device),
        // Don't connect if another device took the call or we're busy.
        Some(_) => return cmds,
        None if busy => return cmds,
        None => {
            let sender = model.domain.self_name.clone();
            let (started, recorded) = record(
                model,
                friend,
                Content::Call {
                    sender,
                    incoming: false,
                    video,
                },
            );
            cmds.extend(recorded);
            model.session.calls.insert(
                friend,
                Call {
                    started,
                    incoming: false,
                    video,
                    device: Some(device),
                    connected_at: None,
                },
            );
        }
    }
    cmds.push(Cmd::Tox(ToxAction::CallConnect {
        friend,
        device,
        video,
    }));
    cmds.extend(super::facts::push_live(model));
    cmds
}

pub fn connected(model: &mut Model, friend: PublicKey) -> Vec<Cmd> {
    let time = now(model);
    if let Some(call) = model.session.calls.get_mut(&friend) {
        call.connected_at = Some(time);
    }
    Vec::new()
}

/// Ends the calls that Tox ended when it stopped, and the calls that a crash
/// left open.
pub fn restarted(model: &mut Model) -> Vec<Cmd> {
    model.session.calls.clear();
    let me = model.domain.self_public_key();
    let graphs: Vec<GraphId> = model.events.heads().map(|(graph, _)| *graph).collect();
    let mut open = Vec::new();
    for graph in graphs {
        let events = model.events.graph(&graph);
        let ended: HashSet<EventId> = events
            .iter()
            .filter_map(|(_, event)| match event.content {
                Content::CallEnded { call, .. } => Some(call),
                Content::Received { .. }
                | Content::Send { .. }
                | Content::Sent { .. }
                | Content::Delivered { .. }
                | Content::Notice { .. }
                | Content::File { .. }
                | Content::FileEnded { .. }
                | Content::FileAnswered { .. }
                | Content::Call { .. }
                | Content::ReceivedPrivately { .. }
                | Content::SendPrivately { .. }
                | Content::PeerJoined { .. }
                | Content::PeerLeft { .. }
                | Content::PeerRenamed { .. }
                | Content::TopicSet { .. }
                | Content::TitleSet { .. }
                | Content::Moderated { .. }
                | Content::WantFriend { .. }
                | Content::UnwantFriend { .. }
                | Content::ReadUpTo { .. }
                | Content::FriendRequest { .. }
                | Content::MergeChat { .. }
                | Content::RelayBot { .. }
                | Content::Fact { .. }
                | Content::Want { .. }
                | Content::ChatInvite { .. }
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
                | Content::Refused { .. }
                | Content::Unknown { .. } => None,
            })
            .collect();
        open.extend(
            events
                .iter()
                .filter(|(id, event)| {
                    matches!(event.content, Content::Call { .. }) && !ended.contains(id)
                })
                .map(|(id, _)| (graph, *id)),
        );
    }
    let time = now(model);
    let records = open
        .into_iter()
        .map(|(graph, call)| {
            let content = Content::CallEnded {
                call,
                duration: None,
                declined: false,
            };
            model.events.create(graph, me, time, content).1
        })
        .collect();
    let mut cmds = model.persist(records);
    cmds.extend(super::facts::push_live(model));
    cmds
}

pub fn ended(model: &mut Model, friend: PublicKey) -> Vec<Cmd> {
    end(model, friend, false)
}

/// Records the end of the call with `friend`: `declined` if a device declined
/// it while ringing, so it wasn't missed.
fn end(model: &mut Model, friend: PublicKey, declined: bool) -> Vec<Cmd> {
    let Some(call) = model.session.calls.remove(&friend) else {
        return Vec::new();
    };
    let time = now(model);
    #[cfg_attr(
        tokstyle,
        expect(tokstyle::peer_panic, reason = "both are our clock's times")
    )]
    let duration = call
        .connected_at
        .map(|at| u64::try_from(time - at).unwrap_or(0));
    let (_, mut cmds) = record(
        model,
        friend,
        Content::CallEnded {
            call: call.started,
            duration,
            declined: declined && call.incoming && call.device.is_none(),
        },
    );
    cmds.extend(super::facts::push_live(model));
    cmds
}
