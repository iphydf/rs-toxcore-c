//! toxxi's side of account sync. The protocol itself is in `tox_sync`.

pub mod avatars;
pub mod calls;
pub mod devices;
pub mod facts;
pub mod files;
pub mod history;
pub mod invites;
pub mod linked;
pub mod mute;
pub mod previews;
pub mod push;
pub mod trace;

pub use tox_sync::{
    account, event, fact, frame, pairing, preview, protocol, replica, session, setting, store, wake,
};

use std::collections::HashSet;

use toxcore::tox::Connection;
use toxcore::types::{Address, PublicKey};

use crate::config::Config;
use crate::model::{ConsoleMessageType, FriendInfo, MessageStatus, Model, PendingItem, WindowId};
use crate::msg::{Cmd, IOAction, ToxAction};
use crate::view::View;
use account::AccountState;
use event::{ChatId, Content, Event, EventId, GraphId};
use fact::is_wishable;
use fact::{Subject, Value};
use protocol::{Features, SessionMessage};
use setting::Scope;

pub fn is_device(config: &Config, pk: &PublicKey) -> bool {
    config.sync_devices.contains(pk)
}

pub fn set_device<V: View>(model: &mut Model<V>, pk: PublicKey, allowed: bool) -> Vec<Cmd> {
    for config in [&mut model.config, &mut model.saved_config] {
        config.sync_devices.retain(|device| *device != pk);
        if allowed {
            config.sync_devices.push(pk);
        }
    }
    if !allowed {
        end_session(model, &pk);
        model
            .session
            .blob_queue
            .retain(|(device, ..)| *device != pk);
        forget_held(model, pk);
    }
    let mut cmds = vec![Cmd::IO(IOAction::SaveConfig(model.saved_config.clone()))];
    let changes = model.device_changes();
    cmds.extend(model.record_in_account(changes));
    // A new Hello tells the device what it may do now.
    if model
        .domain
        .friends
        .get(&pk)
        .is_some_and(|info| info.connection != Connection::None)
    {
        model.session.greeted.insert(pk);
        cmds.push(Cmd::Tox(ToxAction::SyncSend(pk, hello(&model.config, &pk))));
        // If its Hello offered account sync, start it now.
        if allowed
            && model
                .session
                .hellos
                .get(&pk)
                .is_some_and(|features| features.contains(Features::ACCOUNT_SYNC))
        {
            cmds.extend(start_session(model, pk));
            cmds.extend(files::send_pending(model));
        }
    }
    cmds
}

/// Returns our Hello, which must be the first message of each connection. The
/// Hello of a friend can arrive before Tox reports the friend online.
fn greet<V: View>(model: &mut Model<V>, pk: PublicKey) -> Option<Cmd> {
    model
        .session
        .greeted
        .insert(pk)
        .then(|| Cmd::Tox(ToxAction::SyncSend(pk, hello(&model.config, &pk))))
}

pub fn hello(config: &Config, pk: &PublicKey) -> Vec<u8> {
    let features = if is_device(config, pk) {
        Features::ACCOUNT_SYNC
    } else {
        Features::NONE
    };
    SessionMessage::hello(features).encode()
}

pub fn to_devices(devices: &HashSet<PublicKey>, message: &[u8]) -> Vec<Cmd> {
    devices
        .iter()
        .map(|device| Cmd::Tox(ToxAction::SyncSend(*device, message.to_vec())))
        .collect()
}

/// Resets the session for a new Tox instance, which has no friends online and
/// no calls.
pub fn started<V: View>(model: &mut Model<V>) -> Vec<Cmd> {
    let friends: Vec<PublicKey> = model.domain.friends.keys().copied().collect();
    let mut cmds = Vec::new();
    for pk in friends {
        if let Some(info) = model.domain.friends.get_mut(&pk) {
            info.connection = Connection::None;
        }
        cmds.extend(friend_status(model, pk, Connection::None));
    }
    cmds.extend(calls::restarted(model));
    cmds
}

pub fn friend_status<V: View>(model: &mut Model<V>, pk: PublicKey, status: Connection) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    if status == Connection::None {
        end_session(model, &pk);
        model.session.greeted.remove(&pk);
        model.session.hellos.remove(&pk);
        forget_held(model, pk);
        cmds.extend(files::offline(model, pk));
    } else {
        cmds.extend(greet(model, pk));
        // Retry pending chat invites now that the inviting friend is online.
        cmds.extend(invites::join(model));
        cmds.extend(avatars::send(model, pk));
    }
    cmds
}

/// Forgets the held events of `device`. The next session asks for them again.
fn forget_held<V: View>(model: &mut Model<V>, device: PublicKey) {
    model
        .session
        .held
        .retain(|_, held| held.event.author != device);
    model.session.dropped.retain(|_, from| *from != device);
}

fn name<V: View>(model: &Model<V>, pk: &PublicKey) -> String {
    model
        .domain
        .friends
        .get(pk)
        .map_or_else(|| pk.to_string(), |info| info.name.clone())
}

pub fn received<V: View>(model: &mut Model<V>, pk: PublicKey, message: &[u8]) -> Vec<Cmd> {
    match SessionMessage::decode(message) {
        Ok(Some(SessionMessage::Hello { version, features })) => {
            let account_sync = features.contains(Features::ACCOUNT_SYNC);
            model.add_console_message(
                ConsoleMessageType::Info,
                format!(
                    "{} speaks sync v{}{}",
                    name(model, &pk),
                    version,
                    if account_sync { ", account sync" } else { "" }
                ),
            );
            // A repeated Hello indicates the device restarted before Tox
            // detected disconnect and is waiting for a reply. Devices do not
            // reply to Hello, preventing loops.
            let again = model.session.hellos.insert(pk, features).is_some();
            let mut cmds: Vec<Cmd> = if again && is_device(&model.config, &pk) {
                vec![Cmd::Tox(ToxAction::SyncSend(pk, hello(&model.config, &pk)))]
            } else {
                greet(model, pk).into_iter().collect()
            };
            if account_sync && is_device(&model.config, &pk) {
                cmds.extend(start_session(model, pk));
                cmds.extend(files::send_pending(model));
            } else {
                end_session(model, &pk);
            }
            cmds
        }
        Ok(Some(SessionMessage::Events(events))) if model.session.sync_sessions.contains(&pk) => {
            accept(model, pk, &events)
        }
        Ok(Some(SessionMessage::WantBlob(blob))) if model.session.sync_sessions.contains(&pk) => {
            files::wanted(model, pk, blob)
        }
        Ok(Some(SessionMessage::NoBlob(blob))) if model.session.sync_sessions.contains(&pk) => {
            files::unavailable(model, pk, blob)
        }
        Ok(Some(SessionMessage::Call { friend, action }))
            if model.session.sync_sessions.contains(&pk) =>
        {
            calls::control(model, pk, friend, action)
        }
        Ok(Some(SessionMessage::Read(marks))) if model.session.sync_sessions.contains(&pk) => {
            let advanced = session::merge_read(&marks, &mut model.session.read_marks);
            if advanced.is_empty() {
                return Vec::new();
            }
            let now = model.time_provider.now();
            model.alerts.marked_read(pk, &advanced, now);
            for mark in &advanced {
                if let Some(window_id) = model.window_of(&mark.graph) {
                    model.count_unread(window_id);
                }
            }
            let mut cmds = vec![Cmd::IO(IOAction::SaveReadMarks(model.read_marks_list()))];
            let others: HashSet<PublicKey> = model
                .session
                .sync_sessions
                .iter()
                .copied()
                .filter(|other| *other != pk)
                .collect();
            for msg in session::read_batches(advanced) {
                cmds.extend(to_devices(&others, &msg.encode()));
            }
            cmds
        }
        Ok(Some(message)) if model.session.sync_sessions.contains(&pk) => {
            model.alerts.received(&model.events, &pk, &message);
            to_device(pk, session::answer(&model.events, &message))
        }
        Ok(_) => Vec::new(),
        Err(_) => {
            model.add_console_message(
                ConsoleMessageType::Error,
                format!("Malformed sync message from {}", name(model, &pk)),
            );
            Vec::new()
        }
    }
}

fn to_device(device: PublicKey, messages: Vec<SessionMessage>) -> Vec<Cmd> {
    messages
        .iter()
        .map(|message| Cmd::Tox(ToxAction::SyncSend(device, message.encode())))
        .collect()
}

/// Device event that waits for parent events.
pub struct Held {
    bytes: Vec<u8>,
    event: Event,
}

/// Device permission to write an event. `In` names the window for the event.
enum Allowed {
    /// Kept although the chat is gone. This keeps the graph without gaps.
    Kept,
    In(WindowId),
}

/// Checks whether a device is permitted to author `event` and returns the
/// target window. All other account events are recorded locally by the home.
fn allowed<V: View>(model: &Model<V>, event: &Event) -> Option<Allowed> {
    let in_account = event.graph == GraphId::account(&model.domain.self_public_key());
    let kept = |window_id: Option<WindowId>| Some(window_id.map_or(Allowed::Kept, Allowed::In));
    match &event.content {
        Content::Send { .. } | Content::FileAnswered { .. } => {
            model.window_of(&event.graph).map(Allowed::In)
        }
        Content::SendPrivately { .. } => model
            .window_of(&event.graph)
            .filter(|window_id| matches!(window_id, WindowId::Group(_)))
            .map(Allowed::In),
        // We send it in a friend chat, and refuse it in a group chat.
        Content::File {
            incoming: false,
            file_id: None,
            blob: Some(_),
            ..
        } => model.window_of(&event.graph).map(Allowed::In),
        Content::ReadUpTo { graph, .. } if in_account => kept(model.window_of(graph)),
        Content::MergeChat { chat, into, .. } if in_account => kept(
            model
                .window_of(&into.graph())
                .and(model.window_of(&chat.graph())),
        ),
        Content::RelayBot { chat, .. } if in_account => kept(model.window_of(&chat.graph())),
        Content::NewChat { .. } | Content::JoinChat { .. } if in_account => kept(None),
        Content::InviteToChat { chat, .. } if in_account => kept(model.window_of(&chat.graph())),
        // Devices can add, accept and remove friends, but not account devices:
        // sync goes through those.
        Content::WantFriend { pk, .. } | Content::UnwantFriend { pk }
            if in_account
                && !is_device(&model.config, pk)
                && *pk != model.domain.self_public_key() =>
        {
            kept(None)
        }
        // Devices can add, rename and remove devices, but can't remove this
        // one, because the account is named after it.
        Content::Device { .. } if in_account => kept(None),
        Content::DeviceGone { pk } if in_account && *pk != model.domain.self_public_key() => {
            kept(None)
        }
        Content::Setting { scope, setting } if in_account && setting::fits(setting) => {
            kept(window_of_scope(model, scope))
        }
        Content::ClearSetting { scope, .. } if in_account => kept(window_of_scope(model, scope)),
        // A device says where to wake itself, and nobody else.
        Content::PushEndpoint { device: pk, .. } if in_account && *pk == event.author => kept(None),
        // A device may only describe itself.
        Content::DeviceInfo { device: pk, .. } if in_account && *pk == event.author => kept(None),
        Content::AnswerInvite { invite, .. } if in_account => kept(
            model
                .account
                .invites
                .contains_key(invite)
                .then_some(WindowId::Console),
        ),
        Content::Want { subject, value } if in_account && is_wishable(subject, value) => {
            match subject {
                Subject::Chat(chat) | Subject::Peer { chat, .. } => {
                    kept(model.window_of(&chat.graph()).map(|_| WindowId::Console))
                }
                Subject::Account | Subject::Friend(_) => kept(Some(WindowId::Console)),
            }
        }
        Content::Received { .. }
        | Content::Sent { .. }
        | Content::Delivered { .. }
        | Content::Notice { .. }
        | Content::File { .. }
        | Content::FileEnded { .. }
        | Content::Call { .. }
        | Content::CallEnded { .. }
        | Content::ReceivedPrivately { .. }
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
    }
}

fn window_of_scope<V: View>(model: &Model<V>, scope: &Scope) -> Option<WindowId> {
    match scope {
        Scope::Account => Some(WindowId::Console),
        Scope::Conversation(graph) => model.window_of(graph),
        Scope::Unknown { .. } => None,
    }
}

fn rebuild_account<V: View>(model: &mut Model<V>) {
    model.account = AccountState::of(
        &model.events,
        &GraphId::account(&model.domain.self_public_key()),
    );
}

/// Takes device events in the order they were written, each once all parents
/// are here. Offline events come newest first, because we ask for each event
/// after its child.
fn accept<V: View>(model: &mut Model<V>, device: PublicKey, events: &[Vec<u8>]) -> Vec<Cmd> {
    let mut dropped = 0;
    for bytes in events {
        let id = EventId::of(bytes);
        if model.events.contains(&id)
            || model.session.held.contains_key(&id)
            || model.session.dropped.contains_key(&id)
        {
            continue;
        }
        match Event::decode(bytes) {
            // Devices can only send their own events. Only rank-0 events may omit
            // parent links.
            Ok(event)
                if event.author == device && (!event.parents.is_empty() || event.rank == 0) =>
            {
                model.session.held.insert(
                    id,
                    Held {
                        bytes: bytes.clone(),
                        event,
                    },
                );
            }
            _ => {
                model.session.dropped.insert(id, device);
                dropped += 1;
            }
        }
    }

    // Records grouped by author. The author has these events already.
    let mut records: Vec<(PublicKey, Vec<Vec<u8>>)> = Vec::new();
    let mut cmds = Vec::new();
    while let Some(id) = model
        .session
        .held
        .iter()
        .filter(|(_, held)| held.event.parents.iter().all(|p| model.events.contains(p)))
        .map(|(id, held)| (held.event.rank, *id))
        .min()
        .map(|(_, id)| id)
    {
        let Some(Held { bytes, event }) = model.session.held.remove(&id) else {
            continue;
        };
        match allowed(model, &event).map(|a| (a, model.events.insert(&bytes))) {
            Some((allowed, Ok(_))) => {
                match records
                    .iter_mut()
                    .find(|(author, _)| *author == event.author)
                {
                    Some((_, bytes_of)) => bytes_of.push(bytes),
                    None => records.push((event.author, vec![bytes])),
                }
                cmds.extend(apply(model, allowed, event, id));
            }
            _ => {
                model.session.dropped.insert(id, event.author);
                dropped += 1;
            }
        }
    }
    // Cascade drops to held events that depend on a dropped parent.
    loop {
        let doomed: Vec<EventId> = model
            .session
            .held
            .iter()
            .filter(|(_, held)| {
                held.event
                    .parents
                    .iter()
                    .any(|p| model.session.dropped.contains_key(p))
            })
            .map(|(id, _)| *id)
            .collect();
        if doomed.is_empty() {
            break;
        }
        for id in doomed {
            if let Some(held) = model.session.held.remove(&id) {
                model.session.dropped.insert(id, held.event.author);
                dropped += 1;
            }
        }
    }
    if dropped > 0 {
        model.add_console_message(
            ConsoleMessageType::Error,
            format!("Dropped {} events from device {}", dropped, device),
        );
    }

    let missing: HashSet<EventId> = model
        .session
        .held
        .values()
        .filter(|held| held.event.author == device)
        .flat_map(|held| &held.event.parents)
        .filter(|parent| !model.events.contains(parent) && !model.session.held.contains_key(parent))
        .copied()
        .collect();
    let mut all: Vec<Cmd> = records
        .into_iter()
        .flat_map(|(author, bytes)| model.persist_from(bytes, Some(author)))
        .collect();
    all.extend(cmds);
    all.extend(to_device(device, session::want(missing)));
    all
}

fn apply<V: View>(model: &mut Model<V>, allowed: Allowed, event: Event, id: EventId) -> Vec<Cmd> {
    let window_id = match allowed {
        Allowed::In(window_id) => Some(window_id),
        Allowed::Kept => None,
    };
    // A change from a device can arrive after a later change that was written
    // while it was offline. The later change then wins.
    if matches!(
        event.content,
        Content::WantFriend { .. } | Content::UnwantFriend { .. } | Content::Want { .. }
    ) {
        rebuild_account(model);
    }
    let wanted = |model: &Model<V>, pk| model.account.friends.get(&pk).is_some_and(|f| f.wanted);
    let graph = event.graph;
    match (event.content, window_id) {
        (
            Content::WantFriend {
                pk,
                request_message,
                nospam,
            },
            _,
        ) if wanted(model, pk) => want_friend(model, pk, request_message, nospam),
        (Content::UnwantFriend { pk }, _) if !wanted(model, pk) => unwant_friend(model, pk),
        (Content::WantFriend { .. } | Content::UnwantFriend { .. }, _) => Vec::new(),
        (Content::Want { subject, value }, _)
            if !model.account.is_last_said(&subject, &value, &id) =>
        {
            Vec::new()
        }
        (content @ Content::ReadUpTo { .. }, Some(window_id)) => {
            model.read_elsewhere(window_id, id, &content);
            Vec::new()
        }
        // A change from another device can rank before changes that we already
        // applied.
        (
            Content::MergeChat { .. }
            | Content::RelayBot { .. }
            | Content::Setting { .. }
            | Content::ClearSetting { .. }
            | Content::PushEndpoint { .. }
            | Content::DeviceInfo { .. },
            _,
        ) => {
            rebuild_account(model);
            Vec::new()
        }
        (Content::Device { pk, .. }, _) => {
            rebuild_account(model);
            if is_device(&model.config, &pk) {
                Vec::new()
            } else {
                // Another device paired this friend. They connect once both are
                // friends.
                let mut cmds = vec![Cmd::Tox(ToxAction::AcceptFriend(pk))];
                cmds.extend(set_device(model, pk, true));
                cmds
            }
        }
        (Content::DeviceGone { pk }, _) => {
            rebuild_account(model);
            if is_device(&model.config, &pk) {
                set_device(model, pk, false)
            } else {
                Vec::new()
            }
        }
        (
            Content::NewChat {
                kind,
                name,
                privacy,
            },
            _,
        ) => vec![Cmd::Tox(ToxAction::MakeChat(id, kind, privacy, name))],
        (Content::JoinChat { chat_id, password }, _) => {
            vec![Cmd::Tox(ToxAction::JoinChatById(id, chat_id, password))]
        }
        (Content::InviteToChat { chat, friend }, _) => vec![Cmd::Tox(match chat {
            ChatId::Group(chat_id) => ToxAction::InviteFriendToGroup(chat_id, friend),
            ChatId::Conference(conference_id) => {
                ToxAction::InviteFriendToConference(conference_id, friend)
            }
        })],
        (Content::AnswerInvite { .. }, _) => {
            rebuild_account(model);
            invites::join(model)
        }
        (Content::FileAnswered { file, accepted }, Some(window_id)) => {
            crate::update::answer_file(model, window_id, &file, accepted)
        }
        (
            Content::Want {
                subject: Subject::Account,
                value: Value::Avatar(avatar),
            },
            Some(_),
        ) => avatars::wish(model, event.author, avatar),
        (Content::Want { subject, value }, Some(_)) => facts::wish(model, subject, value),
        (Content::File { .. }, Some(window_id @ WindowId::Friend(_))) => {
            model.add_device_message(window_id, id);
            files::send_pending(model)
        }
        // Groups share files with Tox.Share, which toxxi doesn't have yet.
        (Content::File { .. }, Some(window_id)) => {
            if let Some(msg) = model.add_device_message(window_id, id) {
                model.mark_message_status(window_id, msg.internal_id, MessageStatus::Failed);
            }
            refuse(model, graph, id, "toxxi can't send files to groups yet")
        }
        (
            Content::Send { message, .. } | Content::SendPrivately { message, .. },
            Some(window_id),
        ) => match model.add_device_message(window_id, id) {
            Some(msg) => crate::update::send_pending(
                model,
                window_id,
                msg.internal_id,
                msg.message_type,
                message,
            ),
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Take an event from a device that we can't carry out, and tell the devices
/// why.
fn refuse<V: View>(model: &mut Model<V>, graph: GraphId, event: EventId, reason: &str) -> Vec<Cmd> {
    let time = model.time_provider.now_local().timestamp_millis();
    let me = model.domain.self_public_key();
    let content = Content::Refused {
        event,
        reason: reason.to_owned(),
    };
    let bytes = model.events.create(graph, me, time, content).1;
    model.persist(vec![bytes])
}

/// Carries out a device wish for `pk` as a friend. We accept the request from
/// `pk`, or send a request to the address in the wish.
fn want_friend<V: View>(
    model: &mut Model<V>,
    pk: PublicKey,
    request_message: Option<String>,
    nospam: Option<u32>,
) -> Vec<Cmd> {
    if model.domain.friends.contains_key(&pk) {
        return Vec::new();
    }
    let requested = model
        .domain
        .pending_items
        .iter()
        .any(|item| matches!(item, PendingItem::FriendRequest { pk: from, .. } if *from == pk));
    let action = match nospam {
        _ if requested => ToxAction::AcceptFriend(pk),
        Some(nospam) => ToxAction::AddFriend(
            Address::from_public_key(pk, nospam),
            request_message
                .filter(|message| !message.is_empty())
                .unwrap_or_else(|| "Hello".to_owned()),
        ),
        None => return Vec::new(),
    };
    // Add the friend now, like Tox will once it has the friend. Otherwise the
    // account would record the friend as gone in the meantime.
    model
        .domain
        .friends
        .insert(pk, FriendInfo::new(pk, Connection::None));
    model.ui.list_changed();
    vec![Cmd::Tox(action)]
}

/// Carries out the wish of a device to be rid of `pk`: delete the friend, or
/// decline the request.
fn unwant_friend<V: View>(model: &mut Model<V>, pk: PublicKey) -> Vec<Cmd> {
    if model.domain.friends.contains_key(&pk) {
        return model.remove_friend(pk);
    }
    model
        .domain
        .pending_items
        .retain(|item| !matches!(item, PendingItem::FriendRequest { pk: from, .. } if *from == pk));
    model.ui.list_changed();
    Vec::new()
}

fn start_session<V: View>(model: &mut Model<V>, device: PublicKey) -> Vec<Cmd> {
    model.session.sync_sessions.insert(device);
    let now = model.time_provider.now();
    model.alerts.session_started(&device, now);
    let mut messages = vec![session::summary(&model.events)];
    messages.extend(facts::all_live(model));
    messages.extend(session::read_batches(model.read_marks_list()));
    to_device(device, messages)
}

fn end_session<V: View>(model: &mut Model<V>, device: &PublicKey) {
    model.session.sync_sessions.remove(device);
    model.alerts.session_ended(device);
}
