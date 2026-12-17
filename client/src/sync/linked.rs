//! Linked-device mode after `/link`. The local Tox instance holds only the
//! device key and connects solely to the home node. All UI state is derived
//! from synced account events and facts.

use std::collections::{HashMap, HashSet};

use toxcore::tox::{Address, Connection};
use toxcore::types::{ADDRESS_SIZE, PublicKey};

use super::event::ChatKind;
use super::event::Content;
use super::event::{ChatId, EventId, GraphId};
use super::fact::Privacy;
use super::fact::{Facts, Subject, Value};
use super::facts::{privacy, role, status, tox_connection, tox_role, tox_status, voice_state};
use super::pairing::PairingCode;
use super::protocol::{CallAction, SessionMessage};
use super::replica::Replica;
use crate::model::{
    ConsoleMessageType, FriendInfo, Model, PeerId, PeerInfo, PendingItem, WindowId,
};
use crate::msg::{Cmd, GroupSetting, IOAction, ToxAction, ToxEvent};
use crate::utils::parse_address;
use crate::view::View;

/// Parses a pairing link from `/device pair` on the home: `tox:<home's Tox
/// ID>?pair=<code>`.
pub fn parse_link(link: &str) -> Result<(Address, PairingCode), String> {
    let (address, code) = link
        .strip_prefix("tox:")
        .and_then(|rest| rest.split_once("?pair="))
        .ok_or("a link from /device pair looks like tox:<Tox ID>?pair=<code>")?;
    let address = parse_address(address)?;
    let code = PairingCode::from_hex(code).ok_or("its pairing code isn't 32 hex digits")?;
    Ok((address, code))
}

/// Returns a new link for a device that joins this account. It is valid for
/// `pairing::VALID_FOR`.
pub fn pair_link<V: View>(model: &mut Model<V>) -> String {
    let code = model.session.pairing.issue(model.time_provider.now());
    code.link(&model.domain.tox_id)
}

/// Makes this profile a device of the account that handed out `link`, and asks
/// the home to accept the device key. Only a profile without friends can be
/// linked, because its key becomes the device key, and the home is the only
/// friend of a device.
pub fn link<V: View>(model: &mut Model<V>, link: &str) -> Result<Vec<Cmd>, String> {
    if model.config.home.is_some() {
        return Err("this profile is linked already".to_owned());
    }
    if !model.domain.friends.is_empty() {
        return Err("only a profile without friends can be linked".to_owned());
    }
    // Reject linking while joined to groups or conferences because group
    // history graphs are shared across members.
    if !model.session.group_numbers.is_empty() || !model.session.conference_numbers.is_empty() {
        return Err("leave this profile's groups and conferences first".to_owned());
    }
    let (address, code) = parse_link(link)?;
    let home = address.public_key();
    for config in [&mut model.config, &mut model.saved_config] {
        config.home = Some(home);
    }
    let device = model.domain.tox_id;
    model.domain.tox_id = address;
    // Drop profile history, which belongs to another account. All group members
    // share one history graph, so account history would grow from it.
    model.events = Default::default();
    model.message_events.clear();
    model.domain.conversations.clear();
    model.ui.reset();
    started(model, device, home);
    model.add_console_message(
        ConsoleMessageType::Status,
        format!("Linking to {home}: the home takes this device when it comes online."),
    );
    Ok(vec![
        Cmd::IO(IOAction::SetAsideEvents(format!(
            "events-{}.log",
            device.public_key()
        ))),
        Cmd::IO(IOAction::SaveConfig(model.saved_config.clone())),
        // Set the device name that the home will show.
        Cmd::Tox(ToxAction::SetDeviceName(device_name(model))),
        Cmd::Tox(ToxAction::AddFriend(address, code.request_message())),
    ])
}

/// Returns the display name for this device shown on the home and other
/// linked devices. Includes both hostname and client name to distinguish
/// multiple clients on the same machine.
pub fn device_name<V: View>(model: &Model<V>) -> String {
    if let Some(name) = &model.config.device_name {
        return name.clone();
    }
    match model.host_name.trim() {
        "" | "localhost" => model.app.to_owned(),
        host => format!("{host} ({})", model.app),
    }
}

/// Sets up a linked profile with the Tox key `device`, and shows the copy of
/// the account.
pub fn started<V: View>(model: &mut Model<V>, device: Address, home: PublicKey) {
    model.session.device = Some(device);
    model.session.replica = Some(Replica::new(device.public_key(), &home));
    show_account(model, home);
    let windows: Vec<WindowId> = model.domain.conversations.keys().copied().collect();
    for window_id in windows {
        model.show_history(window_id);
    }
}

/// Handles Tox events on a linked profile. Only the home and syncing with it
/// matter.
pub fn tox_event<V: View>(model: &mut Model<V>, home: PublicKey, event: ToxEvent) -> Vec<Cmd> {
    match event {
        ToxEvent::FriendStatus(pk, status) => {
            if pk != home {
                return Vec::new();
            }
            model.session.home_online = status != Connection::None;
            if model.session.home_online {
                to_home(home, vec![Replica::hello()])
            } else {
                if let Some(replica) = &mut model.session.replica {
                    replica.offline();
                }
                // Clear stale live facts from the disconnected home.
                show_account(model, home);
                Vec::new()
            }
        }
        ToxEvent::SyncMessage(pk, message) if pk == home => received(model, home, &message),
        ToxEvent::Address(address) => {
            model.session.device = Some(address);
            Vec::new()
        }
        // We connect to the friend through a call with the home.
        ToxEvent::CallRinging { friend, .. } if friend == home => {
            super::calls::home_ringing(model, home)
        }
        ToxEvent::CallConnected(friend) if friend == home => {
            super::calls::home_connected(model);
            Vec::new()
        }
        ToxEvent::CallEnded(friend) if friend == home => {
            super::calls::home_ended(model);
            Vec::new()
        }
        ToxEvent::Started => {
            model.session.home_online = false;
            model.session.call = None;
            if let Some(replica) = &mut model.session.replica {
                replica.offline();
            }
            // Also names a device that an older version linked without a name.
            vec![Cmd::Tox(ToxAction::SetDeviceName(device_name(model)))]
        }
        ToxEvent::Message(..)
        | ToxEvent::GroupMessage(..)
        | ToxEvent::GroupPrivateMessage(..)
        | ToxEvent::ConferenceMessage(..)
        | ToxEvent::ConnectionStatus(_)
        | ToxEvent::DhtId(_)
        | ToxEvent::FriendName(..)
        | ToxEvent::FriendStatusMessage(..)
        | ToxEvent::FriendTyping(..)
        | ToxEvent::FriendUserStatus(..)
        | ToxEvent::ReadReceipt(..)
        | ToxEvent::SyncMessage(..)
        | ToxEvent::CallRinging { .. }
        | ToxEvent::CallConnected(_)
        | ToxEvent::CallEnded(_)
        | ToxEvent::MessageSent(..)
        | ToxEvent::GroupMessageSent(..)
        | ToxEvent::ConferenceMessageSent(..)
        | ToxEvent::MessageSendFailed(..)
        | ToxEvent::FriendRequest(..)
        | ToxEvent::GroupInvite { .. }
        | ToxEvent::ConferenceInvite { .. }
        | ToxEvent::GroupCreated(..)
        | ToxEvent::ConferenceCreated(..)
        | ToxEvent::InviteJoined(..)
        | ToxEvent::ChatMade(..)
        | ToxEvent::GroupTopic(..)
        | ToxEvent::GroupName(..)
        | ToxEvent::ConferenceTitle(..)
        | ToxEvent::GroupSelfJoin(_)
        | ToxEvent::GroupJoinFail(..)
        | ToxEvent::GroupSelfRole(..)
        | ToxEvent::GroupSettings(..)
        | ToxEvent::GroupPeerJoin(..)
        | ToxEvent::GroupPeerLeave(..)
        | ToxEvent::GroupPeerName(..)
        | ToxEvent::GroupPeerStatus(..)
        | ToxEvent::GroupModeration { .. }
        | ToxEvent::ConferencePeerJoin(..)
        | ToxEvent::ConferencePeerLeave(..)
        | ToxEvent::ConferencePeerName(..)
        | ToxEvent::FileRecv(..)
        | ToxEvent::FileChunkRequest(..)
        | ToxEvent::FileRecvControl(..)
        | ToxEvent::FileChunkSent(..)
        | ToxEvent::Log { .. } => Vec::new(),
    }
}

/// Maps Tox actions on a linked profile to sync messages. Tox only syncs with
/// the home, which carries out account actions when it hears about them.
/// Messages are sent as the `Send` events recorded with them.
pub fn redirect<V: View>(model: &mut Model<V>, home: PublicKey, cmds: Vec<Cmd>) -> Vec<Cmd> {
    let mut out = Vec::new();
    let mut wishes = Vec::new();
    let mut unsupported = false;
    for cmd in cmds {
        let Cmd::Tox(action) = cmd else {
            out.push(cmd);
            continue;
        };
        match action {
            ToxAction::SyncSend(..)
            | ToxAction::SetDeviceName(..)
            | ToxAction::Bootstrap(..)
            | ToxAction::Reload(..)
            | ToxAction::Save
            | ToxAction::Shutdown
            | ToxAction::CallTake { .. }
            | ToxAction::CallCamera(_)
            | ToxAction::CallMute(_) => out.push(Cmd::Tox(action)),
            ToxAction::AddFriend(address, _) if address.public_key() == home => {
                out.push(Cmd::Tox(action));
            }
            // We hang up on the home ourselves.
            ToxAction::CallHangUp(pk) if pk == home => out.push(Cmd::Tox(action)),
            ToxAction::CallConnect { friend, video, .. } => out.extend(to_home(
                home,
                vec![SessionMessage::Call {
                    friend,
                    action: CallAction::Connect { video },
                }],
            )),
            ToxAction::CallHangUp(friend) => out.extend(to_home(
                home,
                vec![SessionMessage::Call {
                    friend,
                    action: CallAction::HangUp,
                }],
            )),
            ToxAction::SendMessage(..)
            | ToxAction::SendGroupMessage(..)
            | ToxAction::SendGroupPrivateMessage(..)
            | ToxAction::SendConferenceMessage(..)
            | ToxAction::SetTyping(..) => {}
            action @ (ToxAction::SetNospam(_)
            | ToxAction::AddFriend(..)
            | ToxAction::AcceptFriend(_)
            | ToxAction::DeleteFriend(_)
            | ToxAction::CreateGroup(_)
            | ToxAction::CreateConference
            | ToxAction::LeaveGroup(_)
            | ToxAction::DeleteConference(_)
            | ToxAction::JoinGroup(..)
            | ToxAction::AcceptGroupInvite { .. }
            | ToxAction::JoinConference { .. }
            | ToxAction::InviteFriendToGroup(..)
            | ToxAction::InviteFriendToConference(..)
            | ToxAction::MakeChat(..)
            | ToxAction::JoinChatById(..)
            | ToxAction::SetGroupPeerIgnore(..)
            | ToxAction::SetStatusMessage(_)
            | ToxAction::SetStatusType(_)
            | ToxAction::SetName(_)
            | ToxAction::SetGroupNickname(..)
            | ToxAction::SetGroupTopic(..)
            | ToxAction::SetGroupSetting(..)
            | ToxAction::ModerateGroupPeer(..)
            | ToxAction::SetConferenceTopic(..)
            | ToxAction::FileSend { .. }
            | ToxAction::FileControl(..)
            | ToxAction::FileSendChunk(..)
            | ToxAction::FileSeek(..)) => match wish(action) {
                Some(content) => wishes.push(content),
                None => unsupported = true,
            },
        }
    }
    if unsupported {
        model.add_console_message(
            ConsoleMessageType::Error,
            "A linked profile can't do that yet: do it on the home.".to_owned(),
        );
    }
    out.extend(model.record_in_account(wishes));
    out
}

/// Returns the event that asks the home to carry out `action`.
fn wish(action: ToxAction) -> Option<Content> {
    let want = |subject, value| Some(Content::Want { subject, value });
    let group = |id| Subject::Chat(ChatId::Group(id));
    let conference = |id| Subject::Chat(ChatId::Conference(id));
    match action {
        ToxAction::SetName(name) => want(Subject::Account, Value::Name(name)),
        ToxAction::SetStatusMessage(message) => {
            want(Subject::Account, Value::StatusMessage(message))
        }
        ToxAction::SetStatusType(user_status) => {
            want(Subject::Account, Value::Status(status(user_status)))
        }
        ToxAction::AddFriend(address, message) => Some(Content::WantFriend {
            pk: address.public_key(),
            request_message: Some(message),
            nospam: Some(address.nospam()),
        }),
        ToxAction::AcceptFriend(pk) => Some(Content::WantFriend {
            pk,
            request_message: None,
            nospam: None,
        }),
        ToxAction::DeleteFriend(pk) => Some(Content::UnwantFriend { pk }),
        ToxAction::CreateGroup(name) => Some(Content::NewChat {
            kind: ChatKind::Group,
            name,
            privacy: Privacy::Public,
        }),
        ToxAction::CreateConference => Some(Content::NewChat {
            kind: ChatKind::Conference,
            name: String::new(),
            privacy: Privacy::Public,
        }),
        ToxAction::JoinGroup(chat_id, password) => Some(Content::JoinChat { chat_id, password }),
        ToxAction::InviteFriendToGroup(id, friend) => Some(Content::InviteToChat {
            chat: ChatId::Group(id),
            friend,
        }),
        ToxAction::InviteFriendToConference(id, friend) => Some(Content::InviteToChat {
            chat: ChatId::Conference(id),
            friend,
        }),
        ToxAction::LeaveGroup(id) => want(group(id), Value::Joined(false)),
        ToxAction::DeleteConference(id) => want(conference(id), Value::Joined(false)),
        ToxAction::SetGroupTopic(id, topic) => want(group(id), Value::Topic(topic)),
        ToxAction::SetConferenceTopic(id, title) => want(conference(id), Value::Name(title)),
        ToxAction::SetGroupNickname(id, name) => want(group(id), Value::SelfName(name)),
        ToxAction::SetGroupSetting(id, setting) => want(
            group(id),
            match setting {
                GroupSetting::Privacy(p) => Value::Privacy(privacy(p)),
                GroupSetting::PeerLimit(limit) => Value::PeerLimit(u32::from(limit)),
                GroupSetting::Password(password) => Value::Password(password),
                GroupSetting::TopicLock(lock) => Value::TopicLock(lock),
                GroupSetting::VoiceState(v) => Value::VoiceState(voice_state(v)),
            },
        ),
        ToxAction::ModerateGroupPeer(id, pk, new_role) => want(
            Subject::Peer {
                chat: ChatId::Group(id),
                pk,
            },
            new_role.map_or(Value::Present(false), |r| Value::Role(role(r))),
        ),
        ToxAction::SendMessage(..)
        | ToxAction::SendGroupMessage(..)
        | ToxAction::SetNospam(_)
        | ToxAction::SendGroupPrivateMessage(..)
        | ToxAction::SendConferenceMessage(..)
        | ToxAction::AcceptGroupInvite { .. }
        | ToxAction::JoinConference { .. }
        | ToxAction::MakeChat(..)
        | ToxAction::JoinChatById(..)
        | ToxAction::SetGroupPeerIgnore(..)
        | ToxAction::SetTyping(..)
        | ToxAction::SetDeviceName(_)
        | ToxAction::Bootstrap(..)
        | ToxAction::FileSend { .. }
        | ToxAction::FileControl(..)
        | ToxAction::FileSendChunk(..)
        | ToxAction::FileSeek(..)
        | ToxAction::SyncSend(..)
        | ToxAction::CallConnect { .. }
        | ToxAction::CallHangUp(_)
        | ToxAction::CallTake { .. }
        | ToxAction::CallCamera(_)
        | ToxAction::CallMute(_)
        | ToxAction::Reload(_)
        | ToxAction::Save
        | ToxAction::Shutdown => None,
    }
}

/// Requests the next older page of messages from the home.
pub fn older<V: View>(model: &mut Model<V>, home: PublicKey, window_id: WindowId) -> Vec<Cmd> {
    let me = model.domain.self_public_key();
    let (Some(graph), Some(replica)) = (
        super::history::graph_of(&me, window_id),
        &mut model.session.replica,
    ) else {
        return Vec::new();
    };
    to_home(home, replica.older(&model.events, graph))
}

fn to_home(home: PublicKey, messages: Vec<SessionMessage>) -> Vec<Cmd> {
    messages
        .iter()
        .map(|message| Cmd::Tox(ToxAction::SyncSend(home, message.encode())))
        .collect()
}

fn received<V: View>(model: &mut Model<V>, home: PublicKey, message: &[u8]) -> Vec<Cmd> {
    let message = match SessionMessage::decode(message) {
        Ok(Some(message)) => message,
        Ok(None) => return Vec::new(),
        Err(_) => {
            model.add_console_message(
                ConsoleMessageType::Error,
                "Malformed sync message from the home".to_owned(),
            );
            return Vec::new();
        }
    };
    let came: Vec<EventId> = match &message {
        SessionMessage::Events(events) => events
            .iter()
            .map(|bytes| EventId::of(bytes))
            .filter(|id| !model.events.contains(id))
            .collect(),
        SessionMessage::Hello { .. }
        | SessionMessage::Summary(_)
        | SessionMessage::Heads { .. }
        | SessionMessage::Want(_)
        | SessionMessage::History { .. }
        | SessionMessage::WantBlob(_)
        | SessionMessage::NoBlob(_)
        | SessionMessage::Facts { .. }
        | SessionMessage::Call { .. }
        | SessionMessage::Read(_)
        | SessionMessage::Unknown { .. } => Vec::new(),
    };
    let incoming_reads = match &message {
        SessionMessage::Read(marks) => marks.clone(),
        SessionMessage::Hello { .. }
        | SessionMessage::Summary(_)
        | SessionMessage::Heads { .. }
        | SessionMessage::Want(_)
        | SessionMessage::Events(_)
        | SessionMessage::History { .. }
        | SessionMessage::WantBlob(_)
        | SessionMessage::NoBlob(_)
        | SessionMessage::Facts { .. }
        | SessionMessage::Call { .. }
        | SessionMessage::Unknown { .. } => Vec::new(),
    };
    let facts = matches!(message, SessionMessage::Facts { .. });
    let Some(replica) = &mut model.session.replica else {
        return Vec::new();
    };
    let replies = replica.received(&mut model.events, message);

    let mut extra_cmds = Vec::new();
    if !incoming_reads.is_empty() {
        let advanced = super::session::merge_read(&incoming_reads, &mut model.session.read_marks);
        if !advanced.is_empty() {
            for mark in &advanced {
                if let Some(window_id) = model.window_of(&mark.graph) {
                    model.count_unread(window_id);
                }
            }
            extra_cmds.push(Cmd::IO(IOAction::SaveReadMarks(model.read_marks_list())));
        }
    }

    let added: Vec<EventId> = came
        .into_iter()
        .filter(|id| model.events.contains(id))
        .collect();
    let records: Vec<Vec<u8>> = added
        .iter()
        .filter_map(|id| model.events.bytes(id).map(<[u8]>::to_vec))
        .collect();
    show(model, home, &added, facts);
    if records.is_empty() && replies.is_empty() {
        return extra_cmds;
    }
    // The replies tell the home which events we hold. They wait until the
    // events are on disk.
    let replies = replies
        .iter()
        .map(|message| (home, message.encode()))
        .collect();
    extra_cmds.push(Cmd::IO(IOAction::AppendEvents(records, replies)));
    extra_cmds
}

/// Shows the changes from new events and live facts.
fn show<V: View>(model: &mut Model<V>, home: PublicKey, added: &[EventId], facts: bool) {
    let mut graphs = HashSet::new();
    let mut read = HashSet::new();
    for event in added.iter().filter_map(|id| model.events.get(id)) {
        graphs.insert(event.graph);
        if let Content::ReadUpTo { graph, .. } = &event.content {
            read.insert(*graph);
        }
    }
    let account = GraphId::account(&home);
    if facts || graphs.contains(&account) {
        show_account(model, home);
    }
    for graph in &read {
        if let Some(window_id) = model.window_of(graph) {
            model.count_unread(window_id);
        }
    }
    for graph in graphs.iter().filter(|graph| **graph != account) {
        let Some(window_id) = model.window_of(graph) else {
            continue;
        };
        model.ensure_window(window_id);
        model.show_history(window_id);
    }
}

/// Rebuilds profile, friends, pending requests, and chats from account events
/// and live facts.
fn show_account<V: View>(model: &mut Model<V>, home: PublicKey) {
    model.account = super::account::AccountState::of(&model.events, &GraphId::account(&home));
    let mut facts = model.account.facts.clone();
    if model.session.home_online
        && let Some(replica) = &model.session.replica
    {
        facts.update(replica.live().iter().map(|(s, v)| (*s, v.clone())));
    }
    show_profile(model, &facts);
    show_friends(model, home, &facts);
    show_chats(model, &facts);
    super::calls::shown(model, &facts);
    // Open windows for all friends like the home does. Friend history may
    // arrive first.
    let new: Vec<WindowId> = model
        .domain
        .friends
        .keys()
        .map(|pk| WindowId::Friend(*pk))
        .filter(|window_id| !model.domain.conversations.contains_key(window_id))
        .collect();
    for window_id in new {
        model.ensure_window(window_id);
        model.show_history(window_id);
    }
    model.ui.list_changed();
}

fn show_profile<V: View>(model: &mut Model<V>, facts: &Facts) {
    let domain = &mut model.domain;
    for value in facts.of(&Subject::Account) {
        match value {
            Value::Name(name) => domain.self_name = name.clone(),
            Value::StatusMessage(message) => domain.self_status_message = message.clone(),
            Value::Status(status) => {
                if let Some(status) = tox_status(status) {
                    domain.self_status_type = status;
                }
            }
            Value::Address(address) => {
                if let Ok(address) = <[u8; ADDRESS_SIZE]>::try_from(address.as_slice()) {
                    domain.tox_id = Address(address);
                }
            }
            Value::Connection(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => {}
        }
    }
    domain.self_connection_status = facts
        .find(&Subject::Account, |value| match value {
            Value::Connection(connection) => Some(tox_connection(connection)),
            Value::Name(_)
            | Value::StatusMessage(_)
            | Value::Status(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Role(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => None,
        })
        .unwrap_or(Connection::None);
}

fn show_friends<V: View>(model: &mut Model<V>, home: PublicKey, facts: &Facts) {
    let account = &model.account;
    let mut friends = HashMap::new();
    let mut requests = Vec::new();
    for (pk, friend) in &account.friends {
        // Account devices aren't friends.
        if *pk == home || account.devices.contains_key(pk) {
            continue;
        }
        if !friend.wanted {
            if let Some(message) = &friend.request {
                requests.push(PendingItem::FriendRequest {
                    pk: *pk,
                    message: message.clone(),
                });
            }
            continue;
        }
        let subject = Subject::Friend(*pk);
        let mut info = FriendInfo::new(*pk, Connection::None);
        for value in facts.of(&subject) {
            match value {
                Value::Name(name) => info.name = name.clone(),
                Value::StatusMessage(message) => info.status_message = message.clone(),
                Value::Connection(connection) => info.connection = tox_connection(connection),
                Value::Typing(typing) => info.is_typing = *typing,
                Value::LastOnline(time) => info.last_online = Some(*time),
                Value::Status(status) => {
                    if let Some(status) = tox_status(status) {
                        model.session.friend_statuses.insert(*pk, status);
                    }
                }
                Value::Topic(_)
                | Value::Role(_)
                | Value::Privacy(_)
                | Value::PeerLimit(_)
                | Value::Password(_)
                | Value::TopicLock(_)
                | Value::VoiceState(_)
                | Value::Joined(_)
                | Value::SelfName(_)
                | Value::Present(_)
                | Value::Address(_)
                | Value::Call(_)
                | Value::CallRelay(_)
                | Value::SelfKey(_)
                | Value::Avatar(_)
                | Value::Unknown { .. } => {}
            }
        }
        friends.insert(*pk, info);
    }
    for invite in model
        .account
        .invites
        .values()
        .filter(|invite| invite.is_open())
    {
        requests.push(match invite.kind {
            ChatKind::Group => PendingItem::GroupInvite {
                friend: invite.from,
                invite_data: invite.invite.clone(),
                group_name: invite.name.clone(),
            },
            ChatKind::Conference => PendingItem::ConferenceInvite {
                friend: invite.from,
                conference_type: toxcore::types::ConferenceType::Text,
                cookie: invite.invite.clone(),
            },
            ChatKind::Unknown { .. } => continue,
        });
    }
    model.domain.friends = friends;
    // The account decides all pending items.
    model.domain.pending_items = requests;
}

fn show_chats<V: View>(model: &mut Model<V>, facts: &Facts) {
    let chats: Vec<_> = model.account.chats().collect();
    for chat in &chats {
        let window_id = WindowId::from(*chat);
        model.ensure_window(window_id);
        let subject = Subject::Chat(*chat);
        let peers: Vec<PeerInfo> = facts
            .subjects()
            .filter_map(|subject| match subject {
                Subject::Peer { chat: of, pk } if of == chat => Some(*pk),
                Subject::Account | Subject::Friend(_) | Subject::Chat(_) | Subject::Peer { .. } => {
                    None
                }
            })
            .map(|pk| peer(facts, *chat, pk))
            .collect();
        let Some(conv) = model.domain.conversations.get_mut(&window_id) else {
            continue;
        };
        for value in facts.of(&subject) {
            match value {
                Value::Name(name) => conv.name = name.clone(),
                Value::Topic(topic) => conv.topic = Some(topic.clone()),
                Value::SelfName(name) => conv.self_name = Some(name.clone()),
                Value::Role(role) => conv.self_role = tox_role(role),
                Value::StatusMessage(_)
                | Value::Status(_)
                | Value::Connection(_)
                | Value::Typing(_)
                | Value::Privacy(_)
                | Value::PeerLimit(_)
                | Value::Password(_)
                | Value::TopicLock(_)
                | Value::VoiceState(_)
                | Value::Joined(_)
                | Value::Present(_)
                | Value::Address(_)
                | Value::Call(_)
                | Value::CallRelay(_)
                | Value::SelfKey(_)
                | Value::Avatar(_)
                | Value::LastOnline(_)
                | Value::Unknown { .. } => {}
            }
        }
        conv.peers = peers
            .into_iter()
            .map(|peer| PeerInfo {
                is_ignored: conv.ignored_peers.contains(&peer.id.0),
                ..peer
            })
            .collect();
        model.ui.changed(window_id);
    }
    // Remove windows for chats no longer in the account.
    model.ui.retain_windows(&mut |window_id| match window_id {
        WindowId::Group(id) => chats.contains(&ChatId::Group(*id)),
        WindowId::Conference(id) => chats.contains(&ChatId::Conference(*id)),
        WindowId::Console | WindowId::Friend(_) | WindowId::Logs | WindowId::Files => true,
    });
}

fn peer(facts: &Facts, chat: ChatId, pk: PublicKey) -> PeerInfo {
    let mut peer = PeerInfo {
        id: PeerId(pk),
        name: String::new(),
        role: None,
        status: toxcore::tox::UserStatus::None,
        is_ignored: false,
        seen_online: true,
    };
    for value in facts.of(&Subject::Peer { chat, pk }) {
        match value {
            Value::Name(name) => peer.name = name.clone(),
            Value::Role(role) => peer.role = tox_role(role),
            Value::Status(status) => peer.status = tox_status(status).unwrap_or(peer.status),
            Value::StatusMessage(_)
            | Value::Connection(_)
            | Value::Typing(_)
            | Value::Topic(_)
            | Value::Privacy(_)
            | Value::PeerLimit(_)
            | Value::Password(_)
            | Value::TopicLock(_)
            | Value::VoiceState(_)
            | Value::Joined(_)
            | Value::SelfName(_)
            | Value::Present(_)
            | Value::Address(_)
            | Value::Call(_)
            | Value::CallRelay(_)
            | Value::SelfKey(_)
            | Value::Avatar(_)
            | Value::LastOnline(_)
            | Value::Unknown { .. } => {}
        }
    }
    peer
}
