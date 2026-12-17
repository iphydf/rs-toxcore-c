use crate::config::Config;
use crate::model::{
    ConsoleMessageType, FileTransferProgress, FriendInfo, InternalMessageId, MAX_PENDING_ITEMS,
    MessageStatus, Model, PeerId, PeerInfo, PendingItem, TransferStatus, Typing, WindowId,
};
use crate::msg::{
    AppCmd, Cmd, IOAction, IOEvent, Msg, SendFailure, SystemEvent, ToxAction, ToxEvent,
};
use crate::sync::event::{Content, EventId};
use crate::sync::files;
use crate::sync::pairing::PairingCode;
use crate::sync::protocol::BLOB_FILE_KIND;
use crate::text;
use crate::utils::split_message;
use crate::view::View;
use std::path::PathBuf;
use std::time::Duration;
use toxcore::tox::Connection;
use toxcore::types::{
    FileControl, FileId, FileKind, GROUP_MAX_MESSAGE_LENGTH, GroupJoinFail, MAX_MESSAGE_LENGTH,
    MessageType, PublicKey, UserStatus,
};

pub fn accept_file<V: View>(model: &mut Model<V>, pk: PublicKey, file_id: FileId) -> Vec<Cmd> {
    let Some(progress) = model.domain.file_transfers.get_mut(&file_id) else {
        return Vec::new();
    };
    progress.status = TransferStatus::Active;
    receive_file(pk, file_id, progress.filename.clone(), progress.total_size)
}

/// The I/O thread starts the transfer, resuming where an earlier one with this
/// file ID stopped.
pub fn receive_file(pk: PublicKey, file_id: FileId, filename: String, size: u64) -> Vec<Cmd> {
    vec![Cmd::IO(IOAction::OpenFileForReceiving(
        pk, file_id, filename, size,
    ))]
}

/// Cancels a transfer. Tox only sends an event when the friend cancels, so we
/// end our own cancelled transfers here.
pub fn cancel_transfer<V: View>(model: &mut Model<V>, pk: PublicKey, file_id: FileId) -> Vec<Cmd> {
    let mut cmds = vec![Cmd::Tox(ToxAction::FileControl(
        pk,
        file_id,
        FileControl::Cancel,
    ))];
    cmds.extend(transfer_cancelled(model, pk, file_id));
    cmds
}

fn transfer_cancelled<V: View>(model: &mut Model<V>, pk: PublicKey, file_id: FileId) -> Vec<Cmd> {
    model.domain.file_transfers.remove(&file_id);
    let mut cmds = vec![Cmd::IO(IOAction::CancelFile(pk, file_id))];
    if let Some(msg) = model.update_file_status(pk, file_id, MessageStatus::Failed) {
        cmds.extend(model.record(WindowId::Friend(pk), &msg));
    }
    cmds
}

/// Carries out the answer of a device to the event `file`. Devices accept or
/// decline files from a friend, and cancel files to a friend. If a file is no
/// longer offered, it ends as if declined.
pub fn answer_file<V: View>(
    model: &mut Model<V>,
    window_id: WindowId,
    file: &EventId,
    accepted: bool,
) -> Vec<Cmd> {
    let (
        WindowId::Friend(pk),
        Some(&Content::File {
            file_id, incoming, ..
        }),
    ) = (
        window_id,
        model.events.get(file).map(|event| &event.content),
    )
    else {
        return Vec::new();
    };
    if !incoming && !accepted {
        return files::cancel(model, pk, file);
    }
    let Some(file_id) = file_id.filter(|_| incoming) else {
        return Vec::new();
    };
    let offered = model
        .domain
        .file_transfers
        .get(&file_id)
        .is_some_and(|progress| progress.friend_pk == pk && progress.is_receiving);
    if accepted && offered {
        return accept_file(model, pk, file_id);
    }
    let mut cmds = Vec::new();
    if offered {
        model.domain.file_transfers.remove(&file_id);
        cmds.push(Cmd::Tox(ToxAction::FileControl(
            pk,
            file_id,
            FileControl::Cancel,
        )));
    }
    model.ensure_friend_window(pk);
    if let Some(msg) = model.update_file_status(pk, file_id, MessageStatus::Failed) {
        cmds.extend(model.record(window_id, &msg));
    }
    cmds
}

/// Takes in `msg`. The app handles its own input with `input`.
#[cfg_attr(tokstyle, tokstyle::pure)]
pub fn update<V: View, I>(
    model: &mut Model<V>,
    msg: Msg<I>,
    input: impl FnOnce(&mut Model<V>, I) -> Vec<Cmd>,
) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    let tick = matches!(msg, Msg::System(SystemEvent::Tick));

    match msg {
        Msg::Input(event) => cmds.extend(input(model, event)),
        Msg::Tox(event) => cmds.extend(handle_tox_event(model, event)),
        Msg::IO(event) => cmds.extend(handle_io_event(model, event)),
        Msg::System(event) => cmds.extend(handle_system_event(model, event)),
    }
    // Only record account changes on ticks, as messages come many times a
    // second.
    if !tick {
        model.session.account_dirty = true;
    } else if model.session.account_dirty {
        cmds.extend(model.record_account());
    }

    cmds
}

fn pend<V: View>(model: &mut Model<V>, item: PendingItem) {
    if !model.add_pending(item) {
        model.add_console_message(
            ConsoleMessageType::Error,
            format!("Ignored a request: {MAX_PENDING_ITEMS} are waiting already"),
        );
    }
}

fn handle_tox_event<V: View>(model: &mut Model<V>, event: ToxEvent) -> Vec<Cmd> {
    if let Some(home) = model.config.home
        && !matches!(event, ToxEvent::Log { .. })
    {
        return crate::sync::linked::tox_event(model, home, event);
    }
    let mut cmds = Vec::new();
    match event {
        ToxEvent::Message(pk, message_type, bytes) => {
            if let Some(msg) = model.add_friend_message(pk, message_type, text::of(&bytes)) {
                cmds.extend(model.record_received(WindowId::Friend(pk), &msg, bytes));
            }
        }
        ToxEvent::Log {
            level,
            file,
            line,
            func,
            message,
        } => {
            model.add_tox_log(level, file, line, func, message);
        }
        ToxEvent::ConnectionStatus(status) => {
            model.domain.self_connection_status = status;
            model.ui.list_changed();
        }
        ToxEvent::FriendStatus(pk, status) => {
            let was_offline = model
                .domain
                .friends
                .get(&pk)
                .is_none_or(|info| info.connection == Connection::None);
            let info = model
                .domain
                .friends
                .entry(pk)
                .or_insert_with(|| FriendInfo::new(pk, status));
            if status == Connection::None && info.connection != Connection::None {
                info.last_online =
                    u64::try_from(model.time_provider.now_local().timestamp_millis()).ok();
            }
            info.connection = status;
            model.domain.pending_items.retain(
                |item| !matches!(item, PendingItem::FriendRequest { pk: from, .. } if *from == pk),
            );
            model.ui.list_changed();
            cmds.extend(crate::sync::friend_status(model, pk, status));
            if was_offline && status != Connection::None {
                cmds.extend(send_undelivered(model, pk));
            }
        }
        ToxEvent::ChatMade(intent, chat) => {
            cmds.extend(model.record_in_account(vec![Content::ChatJoined { intent, chat }]));
        }
        ToxEvent::InviteJoined(invite, chat) => {
            cmds.extend(crate::sync::invites::joined(model, invite, chat));
        }
        ToxEvent::GroupJoinFail(group, fail) => {
            if let Some(chat_id) = model.session.group_numbers.get(&group).copied() {
                model.add_console_message(
                    ConsoleMessageType::Error,
                    format!("Couldn't join group {}: {:?}", chat_id, fail),
                );
                cmds.extend(crate::sync::invites::refused(
                    model,
                    chat_id,
                    fail == GroupJoinFail::InvalidPassword,
                ));
            }
        }
        ToxEvent::CallRinging { friend, video } => {
            cmds.extend(crate::sync::calls::ringing(model, friend, video));
        }
        ToxEvent::CallConnected(pk) => {
            cmds.extend(crate::sync::calls::connected(model, pk));
        }
        ToxEvent::CallEnded(pk) => {
            cmds.extend(crate::sync::calls::ended(model, pk));
        }
        ToxEvent::SyncMessage(pk, message) => {
            cmds.extend(crate::sync::received(model, pk, &message));
        }
        ToxEvent::FriendName(pk, name) => {
            if let Some(info) = model.domain.friends.get_mut(&pk) {
                info.name = name.clone();
            }
            if let Some(conv) = model.domain.conversations.get_mut(&WindowId::Friend(pk)) {
                conv.name = name.clone();
            }
            model.ui.list_changed();
            // Update the account device record when a linked device changes Tox name.
            if model
                .account
                .devices
                .get(&pk)
                .is_some_and(|known| *known != name)
            {
                cmds.extend(model.record_in_account(vec![Content::Device { pk, name }]));
            }
        }
        ToxEvent::FriendStatusMessage(pk, msg) => {
            if let Some(info) = model.domain.friends.get_mut(&pk) {
                info.status_message = msg;
            }
            model.ui.list_changed();
        }
        ToxEvent::FriendUserStatus(pk, status) => {
            model.session.friend_statuses.insert(pk, status);
        }
        ToxEvent::FriendTyping(pk, is_typing) => {
            if let Some(info) = model.domain.friends.get_mut(&pk) {
                info.is_typing = is_typing;
            }
            model.ui.list_changed();
        }
        ToxEvent::MessageSent(pk, msg_id, internal_id) => {
            if let Some(msg) = model.mark_message_status(
                WindowId::Friend(pk),
                internal_id,
                MessageStatus::Sent(Some(msg_id)),
            ) {
                cmds.extend(model.record(WindowId::Friend(pk), &msg));
            }
        }
        ToxEvent::GroupMessageSent(group, internal_id) => {
            if let Some(chat_id) = model.session.group_numbers.get(&group).copied()
                && let Some(msg) = model.mark_message_status(
                    WindowId::Group(chat_id),
                    internal_id,
                    MessageStatus::Received,
                )
            {
                cmds.extend(model.record(WindowId::Group(chat_id), &msg));
            }
        }
        ToxEvent::ConferenceMessageSent(conference, internal_id) => {
            if let Some(conf_id) = model.session.conference_numbers.get(&conference).copied()
                && let Some(msg) = model.mark_message_status(
                    WindowId::Conference(conf_id),
                    internal_id,
                    MessageStatus::Received,
                )
            {
                cmds.extend(model.record(WindowId::Conference(conf_id), &msg));
            }
        }
        ToxEvent::MessageSendFailed(window_id, internal_id, failure) => {
            let status = match failure {
                SendFailure::Later => MessageStatus::Pending,
                SendFailure::Never => MessageStatus::Failed,
            };
            if let Some(msg) = model.mark_message_status(window_id, internal_id, status) {
                cmds.extend(model.record(window_id, &msg));
            }
        }
        ToxEvent::ReadReceipt(pk, msg_id) => {
            let window = WindowId::Friend(pk);
            let receipted: Vec<_> = model
                .domain
                .conversations
                .get(&window)
                .into_iter()
                .flat_map(|conv| &conv.messages)
                .filter(|m| m.status == MessageStatus::Sent(Some(msg_id)))
                .map(|m| m.internal_id)
                .collect();
            for id in receipted {
                if let Some(m) = model.mark_message_status(window, id, MessageStatus::Received) {
                    cmds.extend(model.record(window, &m));
                }
            }
        }
        ToxEvent::GroupCreated(g, chat_id, n) => {
            model.session.group_numbers.insert(g, chat_id);
            let window_id = WindowId::Group(chat_id);
            let is_new = !model.domain.conversations.contains_key(&window_id);
            model.ensure_group_window(chat_id);
            if let Some(conv) = model.domain.conversations.get_mut(&window_id)
                && let Some(name) = n
            {
                conv.name = name;
            }
            if is_new {
                model.focus(window_id);
            }
            model.ui.list_changed();
        }
        ToxEvent::ConferenceCreated(c, cid) => {
            model.session.conference_numbers.insert(c, cid);
            let window_id = WindowId::Conference(cid);
            let is_new = !model.domain.conversations.contains_key(&window_id);
            model.ensure_conference_window(cid);
            if is_new {
                model.focus(window_id);
            }
            model.ui.list_changed();
        }
        ToxEvent::GroupMessage(group_number, peer, t, m, pk) => {
            if let Some(chat_id) = model.session.group_numbers.get(&group_number).cloned() {
                let s = sender_name(model, WindowId::Group(chat_id), pk, peer);
                if let Some(msg) = model.add_group_message(chat_id, t, s, text::of(&m), pk) {
                    cmds.extend(model.record_received(WindowId::Group(chat_id), &msg, m));
                }
            }
        }
        ToxEvent::GroupPrivateMessage(group_number, peer, t, m, pk) => {
            if let Some(chat_id) = model.session.group_numbers.get(&group_number).cloned() {
                let s = sender_name(model, WindowId::Group(chat_id), Some(pk), peer);
                if let Some(msg) = model.add_private_group_message(chat_id, t, s, text::of(&m), pk)
                {
                    cmds.extend(model.record_received(WindowId::Group(chat_id), &msg, m));
                }
            }
        }
        ToxEvent::ConferenceMessage(conf_number, peer, t, m, pk) => {
            if let Some(conf_id) = model.session.conference_numbers.get(&conf_number).cloned() {
                let s = sender_name(model, WindowId::Conference(conf_id), pk, peer);
                if let Some(msg) = model.add_conference_message(conf_id, t, s, text::of(&m), pk) {
                    cmds.extend(model.record_received(WindowId::Conference(conf_id), &msg, m));
                }
            }
        }
        ToxEvent::FriendRequest(pk, msg) => {
            let now = model.time_provider.now();
            if let Some(code) = PairingCode::from_request(&msg)
                && model.session.pairing.redeem(code, now)
            {
                model.add_status_message(crate::model::MessageContent::Text(format!(
                    "Paired a new device: {}",
                    pk
                )));
                cmds.push(Cmd::Tox(ToxAction::AcceptFriend(pk)));
                cmds.extend(crate::sync::set_device(model, pk, true));
            } else {
                pend(model, PendingItem::FriendRequest { pk, message: msg });
            }
        }
        ToxEvent::GroupInvite {
            friend: pk,
            invite: d,
            name: n,
        } => {
            model.add_console_message(
                ConsoleMessageType::Info,
                format!(
                    "Received group invite for '{}' from {}",
                    n,
                    model.friend_name(&pk)
                ),
            );
            pend(
                model,
                PendingItem::GroupInvite {
                    friend: pk,
                    invite_data: d,
                    group_name: n,
                },
            );
        }
        ToxEvent::ConferenceInvite {
            friend: pk,
            kind: t,
            cookie: c,
        } => {
            pend(
                model,
                PendingItem::ConferenceInvite {
                    friend: pk,
                    conference_type: t,
                    cookie: c,
                },
            );
        }
        ToxEvent::GroupTopic(g, t, setter) => {
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                model.ensure_group_window(chat_id);
                let window_id = WindowId::Group(chat_id);

                let mut changed = false;
                if let Some(conv) = model.domain.conversations.get_mut(&window_id)
                    && conv.topic.as_ref() != Some(&t)
                {
                    conv.topic = Some(t.clone());
                    changed = true;
                }

                if changed {
                    let name = setter
                        .and_then(|pk| model.member_name(window_id, pk))
                        .unwrap_or_default();
                    cmds.extend(model.add_notice(
                        window_id,
                        Content::TopicSet {
                            by: setter,
                            name,
                            topic: t,
                        },
                    ));
                }
            }
        }
        ToxEvent::GroupName(g, n) => {
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                model.ensure_group_window(chat_id);
                let window_id = WindowId::Group(chat_id);

                // The first name isn't a rename.
                let mut renamed = false;
                if let Some(conv) = model.domain.conversations.get_mut(&window_id)
                    && !n.is_empty()
                    && conv.name != n
                {
                    renamed = !conv.name.is_empty();
                    conv.name = n.clone();
                }

                if renamed {
                    cmds.extend(model.add_notice(
                        window_id,
                        Content::TitleSet {
                            by: None,
                            name: String::new(),
                            title: n,
                        },
                    ));
                }
                model.ui.list_changed();
            }
        }
        ToxEvent::GroupSelfJoin(g) => {
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                model.ensure_group_window(chat_id);
            }
        }
        ToxEvent::GroupSettings(g, settings) => {
            if let Some(chat_id) = model.session.group_numbers.get(&g) {
                model.session.group_settings.insert(*chat_id, settings);
            }
        }
        ToxEvent::GroupSelfRole(g, r) => {
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                model.ensure_group_window(chat_id);
                if let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Group(chat_id))
                {
                    conv.self_role = Some(r);
                }
            }
        }
        ToxEvent::ConferenceTitle(c, t, setter) => {
            if let Some(cid) = model.session.conference_numbers.get(&c).cloned() {
                model.ensure_conference_window(cid);
                let window_id = WindowId::Conference(cid);

                // The title of a conference is its name. It's empty while the
                // conference reconnects. Only count the first title as a rename
                // if someone set it.
                let mut renamed = false;
                if let Some(conv) = model.domain.conversations.get_mut(&window_id)
                    && !t.is_empty()
                    && conv.name != t
                {
                    renamed = setter.is_some() || !conv.name.is_empty();
                    conv.name = t.clone();
                }

                if renamed {
                    let name = setter
                        .and_then(|pk| model.member_name(window_id, pk))
                        .unwrap_or_default();
                    cmds.extend(model.add_notice(
                        window_id,
                        Content::TitleSet {
                            by: setter,
                            name,
                            title: t,
                        },
                    ));
                }
                model.ui.list_changed();
            }
        }
        ToxEvent::GroupPeerJoin(g, p, n, r, pk) => {
            if pk == model.domain.self_public_key() {
                return vec![];
            }
            model.session.group_peer_numbers.insert((g, p), pk);

            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                let window_id = WindowId::Group(chat_id);
                // When we join a group, Tox reports all existing members as
                // joining. Only count unknown peers as new joins.
                let mut joined = false;
                if let Some(conv) = model.domain.conversations.get_mut(&window_id) {
                    let is_ignored = conv.ignored_peers.contains(&pk);
                    if is_ignored {
                        // Tox doesn't remember this when a peer leaves.
                        cmds.push(Cmd::Tox(ToxAction::SetGroupPeerIgnore(chat_id, pk, true)));
                    }
                    if let Some(peer) = conv.peers.iter_mut().find(|pinfo| pinfo.id == PeerId(pk)) {
                        peer.name = n.clone();
                        peer.role = Some(r);
                        peer.is_ignored = is_ignored;
                        peer.seen_online = true;
                    } else {
                        conv.peers.push(PeerInfo {
                            id: PeerId(pk),
                            name: n.clone(),
                            role: Some(r),
                            status: UserStatus::None,
                            is_ignored,
                            seen_online: true,
                        });
                        joined = true;
                    }
                }
                if joined {
                    cmds.extend(
                        model.add_notice(window_id, Content::PeerJoined { peer: pk, name: n }),
                    );
                }
            }
        }
        ToxEvent::GroupPeerLeave(g, p) => {
            let pk_opt = model.session.group_peer_numbers.remove(&(g, p));
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                let mut peer_name = None;
                if let Some(conv) = model.domain.conversations.get(&WindowId::Group(chat_id))
                    && let Some(pk) = pk_opt
                    && let Some(peer) = conv.peers.iter().find(|pinfo| pinfo.id == PeerId(pk))
                {
                    peer_name = Some((pk, peer.name.clone()));
                }

                if let Some((peer, name)) = peer_name {
                    cmds.extend(
                        model
                            .add_notice(WindowId::Group(chat_id), Content::PeerLeft { peer, name }),
                    );
                }

                if let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Group(chat_id))
                    && let Some(pk) = pk_opt
                {
                    conv.peers.retain(|pinfo| pinfo.id != PeerId(pk));
                }
            }
        }
        ToxEvent::GroupPeerName(g, p, n, r, pk) => {
            model.session.group_peer_numbers.insert((g, p), pk);

            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned() {
                let mut old_name = None;
                if pk == model.domain.self_public_key() {
                    if let Some(conv) = model
                        .domain
                        .conversations
                        .get_mut(&WindowId::Group(chat_id))
                    {
                        let current_nick =
                            conv.self_name.as_ref().unwrap_or(&model.domain.self_name);
                        if current_nick != &n {
                            old_name = Some(current_nick.clone());
                            conv.self_name = Some(n.clone());
                        }
                        conv.self_role = Some(r);
                    }
                } else if let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Group(chat_id))
                    && let Some(peer) = conv.peers.iter_mut().find(|pinfo| pinfo.id == PeerId(pk))
                {
                    if peer.name != n {
                        old_name = Some(peer.name.clone());
                        peer.name = n.clone();
                    }
                    peer.role = Some(r);
                    peer.seen_online = true;
                }

                if let Some(old) = old_name {
                    cmds.extend(model.add_notice(
                        WindowId::Group(chat_id),
                        Content::PeerRenamed {
                            peer: pk,
                            old,
                            name: n.clone(),
                        },
                    ));
                }
                model.ui.list_changed();
            }
        }
        ToxEvent::GroupPeerStatus(g, p, s) => {
            let pk_opt = model.session.group_peer_numbers.get(&(g, p)).cloned();
            if let Some(chat_id) = model.session.group_numbers.get(&g).cloned()
                && let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Group(chat_id))
                && let Some(pk) = pk_opt
                && let Some(peer) = conv.peers.iter_mut().find(|pinfo| pinfo.id == PeerId(pk))
            {
                peer.status = s;
                peer.seen_online = true;
            }
        }
        ToxEvent::GroupModeration {
            group,
            target,
            event,
            ..
        } => {
            model.add_console_message(
                ConsoleMessageType::Info,
                format!(
                    "Group {}: Moderation event {:?} on peer {}",
                    group, event, target
                ),
            );
        }
        ToxEvent::ConferencePeerJoin(c, _p, n, pk) => {
            if pk == model.domain.self_public_key() {
                return vec![];
            }
            if let Some(cid) = model.session.conference_numbers.get(&c).cloned()
                && let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Conference(cid))
            {
                if let Some(peer) = conv.peers.iter_mut().find(|pinfo| pinfo.id == PeerId(pk)) {
                    peer.name = n;
                    peer.seen_online = true;
                } else {
                    conv.peers.push(PeerInfo {
                        id: PeerId(pk),
                        name: n,
                        role: None,
                        status: UserStatus::None,
                        is_ignored: false,
                        seen_online: true,
                    });
                }
            }
        }
        ToxEvent::ConferencePeerLeave(c, _p, pk) => {
            if let Some(cid) = model.session.conference_numbers.get(&c).cloned()
                && let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Conference(cid))
            {
                conv.peers.retain(|pinfo| pinfo.id != PeerId(pk));
            }
        }
        ToxEvent::ConferencePeerName(c, _p, n, pk) => {
            if let Some(cid) = model.session.conference_numbers.get(&c).cloned()
                && let Some(conv) = model
                    .domain
                    .conversations
                    .get_mut(&WindowId::Conference(cid))
                && let Some(peer) = conv.peers.iter_mut().find(|pinfo| pinfo.id == PeerId(pk))
            {
                peer.name = n;
                peer.seen_online = true;
            }
        }
        ToxEvent::FileRecv(pk, file_id, kind, size, filename) => {
            if kind == BLOB_FILE_KIND {
                return files::offered(model, pk, file_id, size);
            }
            if kind == crate::sync::avatars::FILE_KIND {
                return crate::sync::avatars::offered(model, pk, file_id, size);
            }

            let from = model.friend_name(&pk);
            if kind != FileKind::DATA {
                model.add_console_message(
                    ConsoleMessageType::Info,
                    format!(
                        "Ignored file transfer of kind {} from {}: {}",
                        kind.0, from, filename
                    ),
                );
                cmds.push(Cmd::Tox(ToxAction::FileControl(
                    pk,
                    file_id,
                    FileControl::Cancel,
                )));
                return cmds;
            }

            model.add_console_message(
                ConsoleMessageType::Info,
                format!("File offer from {}: {} ({} bytes)", from, filename, size),
            );
            model.domain.file_transfers.insert(
                file_id,
                FileTransferProgress {
                    filename: filename.clone(),
                    total_size: size,
                    transferred: 0,
                    is_receiving: true,
                    status: TransferStatus::Active,
                    speed: 0.0,
                    last_update: model.time_provider.now(),
                    last_transferred: 0,
                    friend_pk: pk,
                },
            );

            let window_id = WindowId::Friend(pk);
            model.ensure_friend_window(pk);
            if let Some(msg) =
                model.add_file_transfer_message(window_id, false, file_id, filename, size, true)
            {
                cmds.extend(model.record(window_id, &msg));
            }
        }
        ToxEvent::FileRecvControl(pk, file_id, control) => {
            model.add_console_message(
                ConsoleMessageType::Info,
                format!(
                    "File control from {}: ID {}, {:?}",
                    model.friend_name(&pk),
                    file_id,
                    control
                ),
            );

            if control == FileControl::Cancel
                && let Some(stopped) = files::stopped(model, pk, file_id)
            {
                return stopped;
            }

            match control {
                FileControl::Cancel => cmds.extend(transfer_cancelled(model, pk, file_id)),
                FileControl::Pause => {
                    if let Some(p) = model.domain.file_transfers.get_mut(&file_id) {
                        p.status = TransferStatus::Paused;
                    }
                }
                FileControl::Resume => {
                    if let Some(p) = model.domain.file_transfers.get_mut(&file_id) {
                        p.status = TransferStatus::Active;
                    }
                }
            }
        }
        ToxEvent::FileChunkSent(pk, file_id, position, len) => {
            let end = crate::utils::chunk_end(position, len);
            let mut update = None;
            if let Some(progressed) = files::progressed(model, pk, file_id, end) {
                return progressed;
            }

            if let Some(p) = model.domain.file_transfers.get_mut(&file_id) {
                p.update_speed(model.time_provider.now(), end);
                p.transferred = end;
                update = Some((
                    p.transferred,
                    p.total_size,
                    crate::utils::format_speed(p.speed),
                ));
                if p.transferred >= p.total_size {
                    model.session.finishing.insert(file_id);
                    cmds.push(Cmd::IO(IOAction::FinishFile(pk, file_id)));
                }
            }
            if let Some((transferred, total_size, speed)) = update {
                model.update_file_progress(pk, file_id, transferred, total_size, speed);
            }
        }
        // Tox requests 0 bytes at offset 0 exclusively for empty files.
        ToxEvent::FileChunkRequest(friend, file, 0, 0) => {
            cmds.extend(handle_tox_event(
                model,
                ToxEvent::FileChunkSent(friend, file, 0, 0),
            ));
        }
        ToxEvent::FileChunkRequest(pk, file, position, len) if len > 0 => {
            cmds.push(Cmd::IO(IOAction::ReadChunk(pk, file, position, len)));
        }
        ToxEvent::Started => {
            // A fresh Tox instance resets message IDs to 0. Clear old receipt
            // IDs because matching receipts will never arrive.
            for conv in model.domain.conversations.values_mut() {
                for m in &mut conv.messages {
                    if let MessageStatus::Sent(_) = m.status {
                        m.status = MessageStatus::Sent(None);
                    }
                }
            }
            cmds.extend(crate::sync::started(model));
        }
        ToxEvent::Address(addr) => {
            model.domain.tox_id = addr;
        }
        ToxEvent::DhtId(_) | ToxEvent::FileChunkRequest(..) => {}
    }
    cmds
}

fn handle_io_event<V: View>(model: &mut Model<V>, event: IOEvent) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    match event {
        IOEvent::Error(e) => {
            model.add_console_message(ConsoleMessageType::Error, format!("I/O Error: {}", e));
        }
        IOEvent::Pushed(push, outcome) => {
            let now = model.time_provider.now();
            model.alerts.sent(&push, outcome, now);
        }
        IOEvent::FileStarted(pk, file_id, path, size) => {
            if let Some(started) = files::started(model, pk, file_id, path.clone(), size) {
                return started;
            }
            if crate::sync::avatars::is_none_file(&file_id, size) {
                return cmds;
            }
            let filename = path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned();

            model.domain.file_transfers.insert(
                file_id,
                FileTransferProgress {
                    filename: filename.clone(),
                    total_size: size,
                    transferred: 0,
                    is_receiving: false,
                    status: TransferStatus::Active,
                    speed: 0.0,
                    last_update: model.time_provider.now(),
                    last_transferred: 0,
                    friend_pk: pk,
                },
            );

            // Add a message for an outgoing file unless a device message
            // already shows it. Files that are sent again after they ended,
            // e.g. to resume, get a new message.
            let window_id = WindowId::Friend(pk);
            if model.file_message(pk, file_id).is_none_or(|msg| {
                matches!(
                    msg.status,
                    MessageStatus::Failed | MessageStatus::Sent(_) | MessageStatus::Received
                )
            }) && let Some(msg) =
                model.add_file_transfer_message(window_id, true, file_id, filename, size, false)
            {
                cmds.extend(model.record(window_id, &msg));
            }

            cmds.push(Cmd::IO(IOAction::OpenFileForSending(pk, file_id, path)));
        }
        IOEvent::FileChunkRead(pk, file_id, position, len) => {
            let end = crate::utils::chunk_end(position, len);
            let mut update = None;
            if let Some(p) = model.domain.file_transfers.get_mut(&file_id) {
                p.update_speed(model.time_provider.now(), end);
                p.transferred = end;
                update = Some((
                    p.transferred,
                    p.total_size,
                    crate::utils::format_speed(p.speed),
                ));
            }
            if let Some((transferred, total_size, speed)) = update {
                model.update_file_progress(pk, file_id, transferred, total_size, speed);
            }
        }
        IOEvent::FileChunkWritten(pk, file_id, position, len) => {
            let end = crate::utils::chunk_end(position, len);
            if let Some(progressed) = files::progressed(model, pk, file_id, end) {
                return progressed;
            }
            let mut update = None;
            if let Some(p) = model.domain.file_transfers.get_mut(&file_id) {
                p.update_speed(model.time_provider.now(), end);
                p.transferred = end;
                update = Some((
                    p.transferred,
                    p.total_size,
                    crate::utils::format_speed(p.speed),
                ));
                if p.transferred >= p.total_size {
                    model.session.finishing.insert(file_id);
                    cmds.push(Cmd::IO(IOAction::FinishFile(pk, file_id)));
                }
            }
            if let Some((transferred, total_size, speed)) = update {
                model.update_file_progress(pk, file_id, transferred, total_size, speed);
            }
        }
        IOEvent::FileFinished(pk, file_id, blob) => {
            model.session.finishing.remove(&file_id);
            if let Some(blob) = blob {
                model.blobs.insert(blob);
                if let Some(crate::model::MessageContent::FileTransfer { blob: held, .. }) =
                    model.file_message(pk, file_id).map(|msg| &mut msg.content)
                {
                    *held = Some(blob);
                }
            }
            let is_receiving = model
                .domain
                .file_transfers
                .get(&file_id)
                .map(|p| p.is_receiving)
                .unwrap_or(true);

            model.domain.file_transfers.remove(&file_id);

            let status = if is_receiving {
                MessageStatus::Received
            } else {
                MessageStatus::Sent(None)
            };

            if let Some(msg) = model.update_file_status(pk, file_id, status) {
                cmds.extend(model.record(WindowId::Friend(pk), &msg));
            }

            model.add_console_message(
                ConsoleMessageType::Status,
                format!("File transfer finished: ID {}", file_id),
            );
        }
        IOEvent::FileError(pk, file_id, err) => {
            model.add_console_message(ConsoleMessageType::Error, format!("File error: {}", err));
            if let Some(stopped) = files::stopped(model, pk, file_id) {
                return stopped;
            }
            model.domain.file_transfers.remove(&file_id);
            if let Some(msg) = model.update_file_status(pk, file_id, MessageStatus::Failed) {
                cmds.extend(model.record(WindowId::Friend(pk), &msg));
            }
        }
        IOEvent::BlobMissing(pk, blob) => cmds.extend(files::missing(model, pk, blob)),
        IOEvent::BlobStored(pk, blob, ok) => cmds.extend(files::stored(model, pk, blob, ok)),
        IOEvent::AvatarKept(Ok(blob)) => cmds.extend(crate::sync::avatars::kept(model, blob)),
        IOEvent::AvatarKept(Err(e)) => {
            model.add_console_message(
                ConsoleMessageType::Error,
                format!("Can't keep the avatar: {e}"),
            );
        }
    }
    cmds
}

fn handle_system_event<V: View>(model: &mut Model<V>, event: SystemEvent) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    match event {
        SystemEvent::Tick => {
            model.tick_count += 1;
            cmds.extend(model.pushes());
            if let Some(typing) = model.session.typing
                && (model.time_provider.now().duration_since(typing.changed) > TYPING_PAUSE
                    || model.ui.active_window() != Some(WindowId::Friend(typing.friend)))
            {
                cmds.extend(stop_typing(model));
            }
            if model.tick_count.is_multiple_of(25) {
                // Every 5 seconds.
                let mut resends = Vec::new();
                for (&window_id, conv) in &model.domain.conversations {
                    for msg in &conv.messages {
                        if msg.status == MessageStatus::Pending
                            && let Some(bytes) = model.tox_bytes(window_id, msg)
                        {
                            resends.push((window_id, msg.internal_id, msg.message_type, bytes));
                        }
                    }
                }

                for (window_id, internal_id, message_type, content) in resends {
                    cmds.extend(send_pending(
                        model,
                        window_id,
                        internal_id,
                        message_type,
                        content,
                    ));
                }
                cmds.extend(files::send_pending(model));
            }
        }
        SystemEvent::Quit => cmds.push(Cmd::App(AppCmd::Quit)),
        SystemEvent::Show(window) => {
            if model.ui.show(window) {
                model.look(window);
            }
        }
        SystemEvent::Save => cmds.extend([Cmd::Tox(ToxAction::Save), Cmd::App(AppCmd::SaveState)]),
        SystemEvent::Log {
            severity,
            context,
            message,
        } => {
            let console_type = match severity {
                crate::msg::LogSeverity::Info => ConsoleMessageType::Info,
                crate::msg::LogSeverity::Warning => ConsoleMessageType::Status,
                crate::msg::LogSeverity::Error => ConsoleMessageType::Error,
            };
            model.add_console_message(console_type, message.clone());

            if severity == crate::msg::LogSeverity::Error {
                let window_id = match context {
                    crate::msg::LogContext::Global => None,
                    crate::msg::LogContext::Friend(pk) => Some(WindowId::Friend(pk)),
                    crate::msg::LogContext::Group(chat_id) => Some(WindowId::Group(chat_id)),
                };

                if let Some(wid) = window_id
                    && let Some(msg) = model.add_system_message_to(
                        wid,
                        ConsoleMessageType::Error,
                        crate::model::MessageContent::Text(message),
                    )
                {
                    cmds.extend(model.record(wid, &msg));
                }
            }
        }
    }
    cmds
}

/// Sends `text` to `window_id`, split into parts that Tox accepts.
pub fn send_text<V: View>(
    model: &mut Model<V>,
    window_id: WindowId,
    text: &str,
    message_type: MessageType,
) -> Vec<Cmd> {
    let mut cmds = stop_typing(model);
    for part in split_message(text, message_limit(window_id)) {
        let (internal_id, msg) = model.add_outgoing_message(window_id, message_type, part.clone());
        cmds.extend(model.record(window_id, &msg));
        cmds.extend(send_pending(
            model,
            window_id,
            internal_id,
            message_type,
            part.into_bytes(),
        ));
    }
    cmds
}

/// We stop typing after this long without a change to the message.
const TYPING_PAUSE: Duration = Duration::from_secs(3);

/// Tells the friend of the active window whether we're typing a message.
/// Call it on each change to the message.
pub fn typed<V: View>(model: &mut Model<V>, typing: bool) -> Vec<Cmd> {
    let friend = match model.ui.active_window() {
        Some(WindowId::Friend(friend)) if typing && model.domain.friends.contains_key(&friend) => {
            friend
        }
        _ => return stop_typing(model),
    };
    let changed = model.time_provider.now();
    let mut cmds = Vec::new();
    if model
        .session
        .typing
        .is_none_or(|typing| typing.friend != friend)
    {
        cmds.extend(stop_typing(model));
        cmds.push(Cmd::Tox(ToxAction::SetTyping(friend, true)));
    }
    model.session.typing = Some(Typing { friend, changed });
    cmds
}

fn stop_typing<V: View>(model: &mut Model<V>) -> Vec<Cmd> {
    model
        .session
        .typing
        .take()
        .map(|typing| Cmd::Tox(ToxAction::SetTyping(typing.friend, false)))
        .into_iter()
        .collect()
}

/// Accepts the pending request or invite at `index`, with `password` for a
/// group. Returns None if there is no such item.
pub fn accept_pending<V: View>(
    model: &mut Model<V>,
    index: usize,
    password: Option<String>,
) -> Option<Vec<Cmd>> {
    let item = model.domain.pending_items.get(index)?.clone();
    // A recorded invite stays pending until we join it. A friend request
    // stays pending until we add the friend.
    let invite = model.invite_of(&item);
    if invite.is_none() && !matches!(item, PendingItem::FriendRequest { .. }) {
        model.domain.pending_items.remove(index);
    }
    Some(match (invite, item) {
        (_, PendingItem::FriendRequest { pk, .. }) => vec![Cmd::Tox(ToxAction::AcceptFriend(pk))],
        (Some(invite), PendingItem::GroupInvite { .. }) => {
            crate::sync::invites::answer(model, invite, true, password)
        }
        (Some(invite), PendingItem::ConferenceInvite { .. }) => {
            crate::sync::invites::answer(model, invite, true, None)
        }
        (
            None,
            PendingItem::GroupInvite {
                friend,
                invite_data,
                ..
            },
        ) => vec![Cmd::Tox(ToxAction::AcceptGroupInvite {
            friend,
            invite: invite_data,
            password,
            recorded: None,
        })],
        (None, PendingItem::ConferenceInvite { friend, cookie, .. }) => {
            vec![Cmd::Tox(ToxAction::JoinConference {
                friend,
                cookie,
                recorded: None,
            })]
        }
    })
}

/// Rejects the pending request or invite at `index`. Returns None if there is
/// no such item.
pub fn reject_pending<V: View>(model: &mut Model<V>, index: usize) -> Option<Vec<Cmd>> {
    if index >= model.domain.pending_items.len() {
        return None;
    }
    let item = model.domain.pending_items.remove(index);
    Some(match (model.invite_of(&item), item) {
        (Some(invite), _) => crate::sync::invites::answer(model, invite, false, None),
        // Only the home has friend requests. Linked profiles pass this on to
        // it.
        (None, PendingItem::FriendRequest { pk, .. }) if model.config.home.is_some() => {
            vec![Cmd::Tox(ToxAction::DeleteFriend(pk))]
        }
        (None, PendingItem::FriendRequest { .. })
        | (None, PendingItem::GroupInvite { .. })
        | (None, PendingItem::ConferenceInvite { .. }) => vec![],
    })
}

/// Returns the commands after a change of the settings from `old`. The
/// commands save the settings. Some changes also need a reload of Tox.
pub fn settings_changed<V: View>(model: &Model<V>, old: &Config) -> Vec<Cmd> {
    let mut cmds = vec![Cmd::IO(IOAction::SaveConfig(model.saved_config.clone()))];
    if model.config.requires_restart(old) {
        cmds.push(Cmd::App(AppCmd::ReloadTox));
    }
    cmds
}

/// Sets the name of the profile.
pub fn set_name<V: View>(model: &mut Model<V>, name: String) -> Vec<Cmd> {
    model.domain.self_name = name.clone();
    vec![Cmd::Tox(ToxAction::SetName(name))]
}

/// Sets the nickname of `friend`. An empty nickname shows the friend's own name
/// again.
pub fn set_nickname<V: View>(
    model: &mut Model<V>,
    friend: PublicKey,
    nickname: String,
) -> Vec<Cmd> {
    for config in [&mut model.config, &mut model.saved_config] {
        if nickname.is_empty() {
            config.nicknames.remove(&friend);
        } else {
            config.nicknames.insert(friend, nickname.clone());
        }
    }
    model.ui.list_changed();
    vec![Cmd::IO(IOAction::SaveConfig(model.saved_config.clone()))]
}

/// Tells friends whether we're away or busy.
pub fn set_status<V: View>(model: &mut Model<V>, status: UserStatus) -> Vec<Cmd> {
    model.domain.self_status_type = status;
    vec![Cmd::Tox(ToxAction::SetStatusType(status))]
}

/// Sets the status message of the profile.
pub fn set_status_message<V: View>(model: &mut Model<V>, message: String) -> Vec<Cmd> {
    model.domain.self_status_message = message.clone();
    vec![Cmd::Tox(ToxAction::SetStatusMessage(message))]
}

/// Returns the action that sends the file at `path` to `friend`, or that
/// resumes the earlier transfer `resume`. Returns None if there is no such
/// file.
pub fn send_file<V: View>(
    model: &Model<V>,
    friend: PublicKey,
    path: PathBuf,
    resume: Option<FileId>,
) -> Option<ToxAction> {
    let size = model.disk.size(&path)?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_owned());
    Some(ToxAction::FileSend {
        friend,
        kind: FileKind::DATA,
        size,
        name,
        path,
        resume,
    })
}

/// Returns the action that adds the friend with `id`. A Tox ID sends a friend
/// request with `message`. A bare public key can't receive a friend request,
/// so it adds the friend without one. Returns the problem if `id` is neither.
pub fn add_friend(id: &str, message: String) -> Result<ToxAction, String> {
    if let Some(key) = crate::utils::parse_hex(id) {
        return Ok(ToxAction::AcceptFriend(PublicKey(key)));
    }
    let address = crate::utils::parse_address(id)?;
    Ok(ToxAction::AddFriend(address, message))
}

/// Returns the character ranges (not byte ranges) of the blocked strings of
/// `config` in `text`.
pub fn blocked_ranges(config: &Config, text: &str) -> Vec<(usize, usize)> {
    config
        .blocked_strings
        .iter()
        .flat_map(|blocked| find_ignoring_case(text, blocked))
        .collect()
}

/// Returns the character ranges (not byte ranges) where `pattern` is in
/// `text`, ignoring case. They don't overlap.
fn find_ignoring_case(text: &str, pattern: &str) -> Vec<(usize, usize)> {
    let pattern: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let text: Vec<char> = text.chars().collect();
    // The number of characters from `start` that match the pattern.
    let match_at = |start: usize| {
        let mut want = pattern.iter();
        for (n, c) in text[start..].iter().enumerate() {
            for lower in c.to_lowercase() {
                if want.next() != Some(&lower) {
                    return None;
                }
            }
            if want.len() == 0 {
                return Some(n + 1);
            }
        }
        None
    };
    let mut found = Vec::new();
    let mut start = 0;
    while start < text.len() {
        match match_at(start) {
            Some(len) => {
                found.push((start, start + len));
                start += len;
            }
            None => start += 1,
        }
    }
    found
}

/// Sends messages to a friend again if Tox didn't get a receipt for them,
/// because Tox drops them when the friend goes offline. Messages from before a
/// restart may well have arrived, so we don't resend those.
fn send_undelivered<V: View>(model: &mut Model<V>, pk: PublicKey) -> Vec<Cmd> {
    let window_id = WindowId::Friend(pk);
    let Some(conv) = model.domain.conversations.get(&window_id) else {
        return Vec::new();
    };
    let undelivered: Vec<_> = conv
        .messages
        .iter()
        .filter(|msg| msg.is_self && matches!(msg.status, MessageStatus::Sent(Some(_))))
        .filter_map(|msg| {
            let bytes = model.tox_bytes(window_id, msg)?;
            Some((msg.internal_id, msg.message_type, bytes))
        })
        .collect();
    undelivered
        .into_iter()
        .flat_map(|(internal_id, message_type, bytes)| {
            send_pending(model, window_id, internal_id, message_type, bytes)
        })
        .collect()
}

pub fn message_limit(window_id: WindowId) -> usize {
    match window_id {
        WindowId::Group(_) => GROUP_MAX_MESSAGE_LENGTH,
        WindowId::Console
        | WindowId::Friend(_)
        | WindowId::Conference(_)
        | WindowId::Logs
        | WindowId::Files => MAX_MESSAGE_LENGTH,
    }
}

/// Sends a pending message. It stays `Sending` until Tox takes it.
pub fn send_pending<V: View>(
    model: &mut Model<V>,
    window_id: WindowId,
    internal_id: InternalMessageId,
    message_type: MessageType,
    content: Vec<u8>,
) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    let mut privately = None;
    if let Some(msg) = model.mark_message_status(window_id, internal_id, MessageStatus::Sending) {
        privately = msg.privately;
        cmds.extend(model.record(window_id, &msg));
    }
    // Device messages can be longer than Tox allows, so we split them. A split
    // message is delivered when Tox delivers all parts.
    let limit = message_limit(window_id);
    let parts: Vec<Vec<u8>> = match String::from_utf8(content) {
        Ok(text) => split_message(&text, limit)
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        Err(e) => e.into_bytes().chunks(limit).map(<[u8]>::to_vec).collect(),
    };
    for part in parts {
        cmds.push(Cmd::Tox(match window_id {
            WindowId::Friend(pk) => ToxAction::SendMessage(pk, message_type, part, internal_id),
            WindowId::Group(chat_id) => match privately {
                Some(pk) => {
                    ToxAction::SendGroupPrivateMessage(chat_id, pk, message_type, part, internal_id)
                }
                None => ToxAction::SendGroupMessage(chat_id, message_type, part, internal_id),
            },
            WindowId::Conference(conf_id) => {
                ToxAction::SendConferenceMessage(conf_id, message_type, part, internal_id)
            }
            WindowId::Console | WindowId::Logs | WindowId::Files => return cmds,
        }));
    }
    cmds
}

/// Returns the name of the peer in the member list, or "Peer N" if the peer
/// isn't in the list.
fn sender_name<V: View>(
    model: &Model<V>,
    window_id: WindowId,
    pk: Option<PublicKey>,
    number: impl std::fmt::Display,
) -> String {
    pk.and_then(|pk| model.member_name(window_id, pk))
        .unwrap_or_else(|| format!("Peer {number}"))
}
