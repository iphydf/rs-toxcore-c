//! Account calls with friends, taken by the devices. The home rings the
//! devices and connects the device that answers or calls. It also keeps the
//! call history. A client with sound can take calls itself.

use crate::view::View;
use std::collections::HashSet;

use toxcore::tox::Connection;
use toxcore::types::PublicKey;

use crate::model::{ConsoleMessageType, Model, WindowId};
use crate::msg::{Cmd, ToxAction};

use super::event::{Content, EventId, GraphId};
use super::fact::{CallState, Subject};
use super::history;
use super::protocol::CallAction;

#[derive(Debug, Clone)]
pub struct Call {
    /// Initial `Content::Call` event ID.
    pub started: EventId,
    pub incoming: bool,
    pub video: bool,
    /// Device that answered or placed the call. None before that.
    pub device: Option<PublicKey>,
    /// Connection timestamp in milliseconds.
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

/// A call on the microphone and speaker of this device.
#[derive(Debug, Clone)]
pub struct OwnCall {
    pub friend: PublicKey,
    pub outgoing: bool,
    /// Connection timestamp in milliseconds. None while it rings.
    pub connected_at: Option<i64>,
    pub muted: bool,
    /// True if our camera films.
    pub video: bool,
    /// On a linked profile: true once the home shows the call. The call is
    /// over when the home stops showing it.
    pub shown: bool,
}

/// Returns each friend calling us and whether they want video.
pub fn ringing_here<V: View>(model: &Model<V>) -> Vec<(PublicKey, bool)> {
    match (&model.config.home, &model.session.replica) {
        (Some(_), Some(replica)) if model.session.home_online => model
            .domain
            .friends
            .keys()
            .filter_map(|pk| match replica.live().call(&Subject::Friend(*pk)) {
                Some(CallState::Ringing { video }) => Some((*pk, *video)),
                Some(CallState::None | CallState::Answered | CallState::Unknown { .. }) | None => {
                    None
                }
            })
            .collect(),
        (Some(_), _) => Vec::new(),
        (None, _) => model
            .session
            .calls
            .iter()
            .filter(|(_, call)| call.incoming && call.device.is_none())
            .map(|(pk, call)| (*pk, call.video))
            .collect(),
    }
}

/// Returns true if we can call `friend` now. Tox only calls friends that are
/// online. A home takes one call at a time, and a linked profile calls through
/// its home.
pub fn can_call<V: View>(model: &Model<V>, friend: &PublicKey) -> bool {
    let online = model
        .domain
        .friends
        .get(friend)
        .is_some_and(|info| info.connection != Connection::None);
    let free = match (&model.config.home, &model.session.replica) {
        (Some(_), Some(replica)) if model.session.home_online => {
            model.domain.friends.keys().all(|pk| {
                matches!(
                    replica.live().call(&Subject::Friend(*pk)),
                    Some(CallState::None) | None
                )
            })
        }
        (Some(_), _) => false,
        (None, _) => model.session.calls.is_empty(),
    };
    online && free && model.session.call.is_none()
}

/// Answers the call from `friend` on our own media. Without a call, we call
/// `friend`. `video` turns the camera on.
pub fn take<V: View>(model: &mut Model<V>, friend: PublicKey, video: bool) -> Vec<Cmd> {
    let outgoing = !ringing_here(model).iter().any(|(pk, _)| *pk == friend);
    if model.session.call.is_some() || (outgoing && !can_call(model, &friend)) {
        return Vec::new();
    }
    let me = model.domain.self_public_key();
    let cmds = match model.config.home {
        // The home answers or calls the friend. Then it calls us.
        Some(_) => vec![Cmd::Tox(ToxAction::CallConnect {
            friend,
            device: me,
            video,
        })],
        None => connect(model, me, friend, video),
    };
    // A home refuses a call with a stranger.
    let taken = model.config.home.is_some()
        || model
            .session
            .calls
            .get(&friend)
            .is_some_and(|call| call.device == Some(me));
    if taken {
        model.session.call = Some(OwnCall {
            friend,
            outgoing,
            connected_at: None,
            muted: false,
            video,
            shown: false,
        });
        model.ui.list_changed();
    }
    cmds
}

/// Hangs up on `friend`. A ringing call is declined.
pub fn hang_up<V: View>(model: &mut Model<V>, friend: PublicKey) -> Vec<Cmd> {
    if model
        .session
        .call
        .as_ref()
        .is_some_and(|call| call.friend == friend)
    {
        model.session.call = None;
    }
    model.ui.list_changed();
    match model.config.home {
        // The home hangs up on the friend. We hang up on the home.
        Some(home) => vec![
            Cmd::Tox(ToxAction::CallHangUp(friend)),
            Cmd::Tox(ToxAction::CallHangUp(home)),
        ],
        None => {
            let me = model.domain.self_public_key();
            control(model, me, friend, CallAction::HangUp)
        }
    }
}

/// Turns the microphone off or on.
pub fn mute<V: View>(model: &mut Model<V>, muted: bool) -> Vec<Cmd> {
    let Some(call) = &mut model.session.call else {
        return Vec::new();
    };
    call.muted = muted;
    model.ui.list_changed();
    vec![Cmd::Tox(ToxAction::CallMute(muted))]
}

/// Turns our camera on or off.
pub fn film<V: View>(model: &mut Model<V>, on: bool) -> Vec<Cmd> {
    let Some(call) = &mut model.session.call else {
        return Vec::new();
    };
    call.video = on;
    model.ui.list_changed();
    vec![Cmd::Tox(ToxAction::CallCamera(on))]
}

/// Handles the home calling a linked profile. It calls us for the call that we
/// took, so we answer only then.
pub fn home_ringing<V: View>(model: &mut Model<V>, home: PublicKey) -> Vec<Cmd> {
    match &model.session.call {
        Some(call) if call.connected_at.is_none() => vec![Cmd::Tox(ToxAction::CallTake {
            friend: home,
            video: call.video,
        })],
        Some(_) | None => vec![Cmd::Tox(ToxAction::CallHangUp(home))],
    }
}

/// Handles the call with the home connecting on a linked profile.
pub fn home_connected<V: View>(model: &mut Model<V>) {
    let time = now(model);
    if let Some(call) = &mut model.session.call {
        call.connected_at = Some(time);
    }
    model.ui.list_changed();
}

/// Handles the end of the call with the home on a linked profile.
pub fn home_ended<V: View>(model: &mut Model<V>) {
    model.session.call = None;
    model.ui.list_changed();
}

/// On a linked profile, ends the call once the home stops showing it.
pub fn shown<V: View>(model: &mut Model<V>, facts: &super::fact::Facts) {
    let Some(call) = &mut model.session.call else {
        return;
    };
    match facts.call(&Subject::Friend(call.friend)) {
        Some(CallState::Ringing { .. } | CallState::Answered) => call.shown = true,
        Some(CallState::None | CallState::Unknown { .. }) | None if call.shown => {
            model.session.call = None;
            model.ui.list_changed();
        }
        Some(CallState::None | CallState::Unknown { .. }) | None => {}
    }
}

fn now<V: View>(model: &Model<V>) -> i64 {
    model.time_provider.now_local().timestamp_millis()
}

fn record<V: View>(
    model: &mut Model<V>,
    friend: PublicKey,
    content: Content,
) -> (EventId, Vec<Cmd>) {
    let me = model.domain.self_public_key();
    let time = now(model);
    let (id, bytes) = model
        .events
        .create(GraphId::friend(&me, &friend), me, time, content);
    show(model, WindowId::Friend(friend), id);
    (id, model.persist(vec![bytes]))
}

/// Shows the call event `id` in `window_id`: a new call, or the end of one.
fn show<V: View>(model: &mut Model<V>, window_id: WindowId, id: EventId) {
    let Some(content) = model.events.get(&id).map(|event| event.content.clone()) else {
        return;
    };
    if let Content::CallEnded {
        call,
        duration,
        declined,
    } = content
    {
        if let Some(text) = history::ended_call_text(&model.events, &call, duration, declined) {
            model.end_call(window_id, call, text);
        }
        if history::missed_call(&model.events, &call, duration, declined) {
            model.arrived(window_id);
        }
    } else {
        model.add_device_message(window_id, id);
    }
}

fn name<V: View>(model: &Model<V>, friend: &PublicKey) -> String {
    model
        .domain
        .friends
        .get(friend)
        .map_or_else(|| friend.to_string(), |info| info.name.clone())
}

/// Handles a friend calling the account. The call rings on the devices, unless
/// another call is going on: then we decline it, and it's missed.
pub fn ringing<V: View>(model: &mut Model<V>, friend: PublicKey, video: bool) -> Vec<Cmd> {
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
pub fn control<V: View>(
    model: &mut Model<V>,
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

/// Answers a ringing call from `friend` or starts a new outgoing call.
fn connect<V: View>(
    model: &mut Model<V>,
    device: PublicKey,
    friend: PublicKey,
    video: bool,
) -> Vec<Cmd> {
    if !model.domain.friends.contains_key(&friend) || super::is_device(&model.config, &friend) {
        return Vec::new();
    }
    let mut cmds = Vec::new();
    let busy = !model.session.calls.is_empty();
    match model.session.calls.get_mut(&friend) {
        Some(call) if call.device.is_none() => {
            call.device = Some(device);
            model.alerts.answered(&call.started);
        }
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
    // We need no device for our own call.
    let me = model.domain.self_public_key();
    cmds.push(Cmd::Tox(if device == me {
        ToxAction::CallTake { friend, video }
    } else {
        ToxAction::CallConnect {
            friend,
            device,
            video,
        }
    }));
    cmds.extend(super::facts::push_live(model));
    cmds
}

pub fn connected<V: View>(model: &mut Model<V>, friend: PublicKey) -> Vec<Cmd> {
    let time = now(model);
    if let Some(call) = model.session.calls.get_mut(&friend) {
        call.connected_at = Some(time);
    }
    if let Some(call) = &mut model.session.call
        && call.friend == friend
    {
        call.connected_at = Some(time);
        model.ui.list_changed();
    }
    Vec::new()
}

/// Records `CallEnded` for any calls left open across a restart or crash.
pub fn restarted<V: View>(model: &mut Model<V>) -> Vec<Cmd> {
    model.session.calls.clear();
    model.session.call = None;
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
                | Content::PushEndpoint { .. }
                | Content::DeviceInfo { .. }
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
    let mut records = Vec::new();
    for (graph, call) in open {
        let content = Content::CallEnded {
            call,
            duration: None,
            declined: false,
        };
        let (id, bytes) = model.events.create(graph, me, time, content);
        if let Some(window_id) = model.window_of(&graph) {
            show(model, window_id, id);
        }
        records.push(bytes);
    }
    let mut cmds = model.persist(records);
    cmds.extend(super::facts::push_live(model));
    cmds
}

pub fn ended<V: View>(model: &mut Model<V>, friend: PublicKey) -> Vec<Cmd> {
    if model
        .session
        .call
        .as_ref()
        .is_some_and(|call| call.friend == friend)
    {
        model.session.call = None;
        model.ui.list_changed();
    }
    end(model, friend, false)
}

/// Records the end of a call with `friend` (passing `declined` if answered
/// with decline while ringing, not missed).
fn end<V: View>(model: &mut Model<V>, friend: PublicKey, declined: bool) -> Vec<Cmd> {
    let Some(call) = model.session.calls.remove(&friend) else {
        return Vec::new();
    };
    let time = now(model);
    #[cfg_attr(
        tokstyle,
        expect(tokstyle::peer_panic, reason = "both timestamps use the local clock")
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
