use super::friend_arg;
use crate::completion::complete_friends;
use crate::model::{MessageContent, Model, PendingItem, WindowId};
use crate::msg::{Cmd, ToxAction};
use crate::utils::parse_id;
use toxcore::types::{GroupChatId, MessageType};

use super::CommandDef;

pub const COMMANDS: &[CommandDef] = &[
    CommandDef {
        name: "close",
        args: (None, ""),
        desc: (
            Some("Close window (leave group/conf)"),
            "Close the current window (and leave if it's a group or conference)",
        ),
        exec: |model, _args| {
            let active_idx = model.ui.active_window_index;
            let window_id = model.ui.window_ids[active_idx];

            if window_id == WindowId::Console {
                model.add_error_message(MessageContent::Text(
                    "Cannot close the console window.".to_owned(),
                ));
                return vec![];
            }

            let cmds = model.close_window(window_id);

            model.add_status_message(MessageContent::Text("Window closed.".to_owned()));

            cmds
        },
        complete: None,
    },
    CommandDef {
        name: "group",
        args: (
            Some("create [name] | join ... | invite ..."),
            "create [name] | join <pk> [name] [pass] | invite <friend> | list",
        ),
        desc: (None, "Manage groups"),
        exec: |model, args| match args {
            ["list", ..] => {
                let mut list = vec!["--- Group List ---".to_owned()];
                let mut mapping: Vec<_> = model.session.group_numbers.iter().collect();
                mapping.sort_by_key(|(k, _)| **k);

                for (num, chat_id) in mapping {
                    let window_id = WindowId::Group(*chat_id);
                    if model.domain.conversations.contains_key(&window_id) {
                        list.push(format!("[{}] {}", num, model.window_name(window_id)));
                    }
                }
                list.push("------------------".to_owned());
                model.add_info_message(MessageContent::List(list));
                vec![]
            }
            ["create", name @ ..] => {
                let name = if name.is_empty() {
                    "Group".to_owned()
                } else {
                    name.join(" ")
                };
                model.add_status_message(MessageContent::Text(format!("Creating group: {}", name)));
                vec![Cmd::Tox(ToxAction::CreateGroup(name))]
            }
            ["join", pk, rest @ ..] => {
                let chat_id = match parse_id(pk, "a group's chat ID") {
                    Ok(id) => GroupChatId(id),
                    Err(problem) => {
                        model.add_error_message(MessageContent::Text(format!(
                            "Not a group's chat ID: {problem}"
                        )));
                        return vec![];
                    }
                };
                let name = rest.first().copied().unwrap_or("Group").to_owned();
                let password = rest.get(1).map(|password| (*password).to_owned());

                model.add_status_message(MessageContent::Text(format!(
                    "Requested to join group {} ({})",
                    pk, name
                )));
                vec![Cmd::Tox(ToxAction::JoinGroup(chat_id, password))]
            }
            ["invite", friend, ..] => {
                let WindowId::Group(chat_id) = model.active_window_id() else {
                    model.add_error_message(MessageContent::Text(
                        "You must be in a group window to invite someone.".to_owned(),
                    ));
                    return vec![];
                };
                let Some(pk) = friend_arg(model, friend) else {
                    return vec![];
                };
                model.add_status_message(MessageContent::Text(format!(
                    "Inviting {} to group",
                    friend
                )));
                vec![Cmd::Tox(ToxAction::InviteFriendToGroup(chat_id, pk))]
            }
            _ => {
                model.add_error_message(MessageContent::Text(
                    "Usage: /group join <pk> [name] [pass]".to_owned(),
                ));
                model.add_error_message(MessageContent::Text(
                    "       /group invite <friend>".to_owned(),
                ));
                vec![]
            }
        },
        complete: Some(|model, args| {
            if args.len() <= 1 {
                let prefix = args.first().copied().unwrap_or("");
                let subs = [
                    ("create", "Create a new group"),
                    ("join", "Join a group by ID"),
                    ("invite", "Invite a friend to the group"),
                    ("list", "List all groups"),
                ];
                return subs
                    .iter()
                    .filter(|(s, _)| s.starts_with(prefix))
                    .map(|(s, d)| (s.to_string(), d.to_string()))
                    .collect();
            }
            if args.len() == 2 && args[0] == "invite" {
                let prefix = args[1];
                return complete_friends(model, prefix);
            }
            vec![]
        }),
    },
    CommandDef {
        name: "conference",
        args: (
            Some("create | join ... | invite ..."),
            "create | join <friend> <cookie> | invite <friend> | list",
        ),
        desc: (None, "Manage conferences"),
        exec: |model, args| match args {
            ["list", ..] => {
                let mut list = vec!["--- Conference List ---".to_owned()];
                let mut mapping: Vec<_> = model.session.conference_numbers.iter().collect();
                mapping.sort_by_key(|(k, _)| **k);

                for (num, cid) in mapping {
                    let window_id = WindowId::Conference(*cid);
                    if model.domain.conversations.contains_key(&window_id) {
                        list.push(format!("[{}] {}", num, model.window_name(window_id)));
                    }
                }
                list.push("-----------------------".to_owned());
                model.add_info_message(MessageContent::List(list));
                vec![]
            }
            ["create", ..] => {
                model.add_status_message(MessageContent::Text("Creating conference...".to_owned()));
                vec![Cmd::Tox(ToxAction::CreateConference)]
            }
            ["join", friend, cookie_hex, ..] => {
                let Some(cookie) = crate::utils::decode_hex(cookie_hex) else {
                    model.add_error_message(MessageContent::Text(format!(
                        "Not a conference cookie: {}",
                        cookie_hex
                    )));
                    return vec![];
                };
                let Some(pk) = friend_arg(model, friend) else {
                    return vec![];
                };
                model.add_status_message(MessageContent::Text(format!(
                    "Joining conference via {} with cookie {}",
                    friend, cookie_hex
                )));
                vec![Cmd::Tox(ToxAction::JoinConference {
                    friend: pk,
                    cookie,
                    recorded: None,
                })]
            }
            ["invite", friend, ..] => {
                let WindowId::Conference(conf_id) = model.active_window_id() else {
                    model.add_error_message(MessageContent::Text(
                        "You must be in a conference window to invite someone.".to_owned(),
                    ));
                    return vec![];
                };
                let Some(pk) = friend_arg(model, friend) else {
                    return vec![];
                };
                model.add_status_message(MessageContent::Text(format!(
                    "Inviting {} to conference",
                    friend
                )));
                vec![Cmd::Tox(ToxAction::InviteFriendToConference(conf_id, pk))]
            }
            _ => {
                model.add_error_message(MessageContent::Text(
                    "Usage: /conference join <friend> <cookie>".to_owned(),
                ));
                model.add_error_message(MessageContent::Text(
                    "       /conference invite <friend>".to_owned(),
                ));
                vec![]
            }
        },
        complete: Some(|model, args| {
            if args.len() <= 1 {
                let prefix = args.first().copied().unwrap_or("");
                let subs = [
                    ("create", "Create a new conference"),
                    ("join", "Join a conference"),
                    ("invite", "Invite a friend"),
                    ("list", "List active conferences"),
                ];
                return subs
                    .iter()
                    .filter(|(s, _)| s.starts_with(prefix))
                    .map(|(s, d)| (s.to_string(), d.to_string()))
                    .collect();
            }
            if args.len() == 2 {
                let prefix = args[1];
                return complete_friends(model, prefix);
            }
            vec![]
        }),
    },
    CommandDef {
        name: "topic",
        args: (None, "<topic>"),
        desc: (None, "Set the topic of the current group or conference"),
        exec: |model, args| {
            if args.is_empty() {
                model.add_error_message(MessageContent::Text(
                    "Usage: /topic <new topic>".to_owned(),
                ));
                return vec![];
            }
            let topic = args.join(" ");
            let window_id = model.active_window_id();

            match window_id {
                WindowId::Group(chat_id) => {
                    model.add_status_message(MessageContent::Text(format!(
                        "Setting group topic to: {}",
                        topic
                    )));
                    vec![Cmd::Tox(ToxAction::SetGroupTopic(chat_id, topic))]
                }
                WindowId::Conference(conf_id) => {
                    model.add_status_message(MessageContent::Text(format!(
                        "Setting conference title to: {}",
                        topic
                    )));
                    vec![Cmd::Tox(ToxAction::SetConferenceTopic(conf_id, topic))]
                }
                WindowId::Console | WindowId::Friend(_) | WindowId::Logs | WindowId::Files => {
                    model.add_error_message(MessageContent::Text(
                        "You must be in a group or conference window to set the topic.".to_owned(),
                    ));
                    vec![]
                }
            }
        },
        complete: None,
    },
    CommandDef {
        name: "pending",
        args: (None, ""),
        desc: (None, "List pending friend requests and invites"),
        exec: |model, _args| {
            let mut list = vec!["--- Pending Items ---".to_owned()];
            if model.domain.pending_items.is_empty() {
                list.push("No pending items.".to_owned());
            } else {
                for (i, item) in model.domain.pending_items.iter().enumerate() {
                    let msg = match item {
                        PendingItem::FriendRequest { pk, message } => {
                            let pk_hex = crate::utils::encode_hex(&pk.0);
                            format!("[{}] Friend Request from {} : {}", i, pk_hex, message)
                        }
                        PendingItem::GroupInvite {
                            friend, group_name, ..
                        } => {
                            format!(
                                "[{}] Group Invite to '{}' from Friend {}",
                                i,
                                group_name,
                                crate::utils::short_key(friend)
                            )
                        }
                        PendingItem::ConferenceInvite { friend, .. } => {
                            format!(
                                "[{}] Conference Invite from Friend {}",
                                i,
                                crate::utils::short_key(friend)
                            )
                        }
                    };
                    list.push(msg);
                }
            }
            list.push("----------------------".to_owned());
            model.add_info_message(MessageContent::List(list));
            vec![]
        },
        complete: None,
    },
    CommandDef {
        name: "accept",
        args: (None, "[index] [password]"),
        desc: (
            None,
            "Accept a pending request or invite, with the group's password if it has one",
        ),
        exec: |model, args| {
            if model.domain.pending_items.is_empty() {
                model.add_error_message(MessageContent::Text("No pending items.".to_owned()));
                return vec![];
            }

            let index = if args.is_empty() {
                0
            } else if let Ok(idx) = args[0].parse::<usize>() {
                idx
            } else {
                model.add_error_message(MessageContent::Text("Invalid index.".to_owned()));
                return vec![];
            };

            if index >= model.domain.pending_items.len() {
                model.add_error_message(MessageContent::Text("Index out of bounds.".to_owned()));
                return vec![];
            }

            let item = model.domain.pending_items[index].clone();
            // A recorded invite stays pending until we join it. A friend
            // request stays pending until we add the friend.
            let invite = model.invite_of(&item);
            if invite.is_none() && !matches!(item, PendingItem::FriendRequest { .. }) {
                model.domain.pending_items.remove(index);
            }
            match item {
                PendingItem::FriendRequest { pk, .. } => {
                    vec![Cmd::Tox(ToxAction::AcceptFriend(pk))]
                }
                PendingItem::GroupInvite {
                    friend,
                    invite_data,
                    group_name,
                    ..
                } => {
                    if let Some(info) = model.domain.friends.get(&friend) {
                        model.add_status_message(MessageContent::Text(format!(
                            "Accepting group invite for '{}' from {}",
                            group_name, info.name
                        )));
                    } else {
                        model.add_status_message(MessageContent::Text(format!(
                            "Accepting group invite for '{}' from {}",
                            group_name,
                            crate::utils::short_key(&friend)
                        )));
                    }

                    let password = args.get(1).map(|password| (*password).to_owned());
                    match invite {
                        Some(invite) => crate::sync::invites::answer(model, invite, true, password),
                        None => vec![Cmd::Tox(ToxAction::AcceptGroupInvite {
                            friend,
                            invite: invite_data,
                            password,
                            recorded: None,
                        })],
                    }
                }
                PendingItem::ConferenceInvite { friend, cookie, .. } => {
                    if let Some(info) = model.domain.friends.get(&friend) {
                        model.add_status_message(MessageContent::Text(format!(
                            "Accepting conference invite from {}",
                            info.name
                        )));
                    }
                    match invite {
                        Some(invite) => crate::sync::invites::answer(model, invite, true, None),
                        None => vec![Cmd::Tox(ToxAction::JoinConference {
                            friend,
                            cookie,
                            recorded: None,
                        })],
                    }
                }
            }
        },
        complete: Some(|model, _args| {
            (0..model.domain.pending_items.len())
                .map(|i| (i.to_string(), "Pending Item".to_string()))
                .collect()
        }),
    },
    CommandDef {
        name: "reject",
        args: (None, "[index]"),
        desc: (None, "Reject a pending request or invite"),
        exec: |model, args| {
            if model.domain.pending_items.is_empty() {
                model.add_error_message(MessageContent::Text("No pending items.".to_owned()));
                return vec![];
            }

            let index = if args.is_empty() {
                0
            } else if let Ok(idx) = args[0].parse::<usize>() {
                idx
            } else {
                model.add_error_message(MessageContent::Text("Invalid index.".to_owned()));
                return vec![];
            };

            if index >= model.domain.pending_items.len() {
                model.add_error_message(MessageContent::Text("Index out of bounds.".to_owned()));
                return vec![];
            }

            let item = model.domain.pending_items.remove(index);
            model.add_status_message(MessageContent::Text("Item rejected.".to_owned()));
            match (model.invite_of(&item), item) {
                (Some(invite), _) => crate::sync::invites::answer(model, invite, false, None),
                // Only the home has friend requests. Linked profiles pass this
                // on to it.
                (None, PendingItem::FriendRequest { pk, .. }) if model.config.home.is_some() => {
                    vec![Cmd::Tox(ToxAction::DeleteFriend(pk))]
                }
                (None, _) => vec![],
            }
        },
        complete: Some(|model, _args| {
            (0..model.domain.pending_items.len())
                .map(|i| (i.to_string(), "Pending Item".to_string()))
                .collect()
        }),
    },
    CommandDef {
        name: "whisper",
        args: (None, "<name|public_key> <text>"),
        desc: (
            None,
            "Send a message to one peer in the current group alone",
        ),
        exec: handle_whisper_command,
        complete: Some(complete_ignore_command),
    },
    CommandDef {
        name: "ignore",
        args: (None, "<name|peer_id>"),
        desc: (None, "Toggle ignore for a peer in the current group"),
        exec: |model, args| handle_ignore_command(model, args, true),
        complete: Some(complete_ignore_command),
    },
    CommandDef {
        name: "unignore",
        args: (None, "<name|peer_id>"),
        desc: (None, "Stop ignoring a peer in the current group"),
        exec: |model, args| handle_ignore_command(model, args, false),
        complete: Some(complete_ignore_command),
    },
];

/// The peer name is the shortest run of words that matches a peer name or key.
/// The rest is the message.
fn handle_whisper_command(model: &mut Model, args: &[&str]) -> Vec<Cmd> {
    let window_id = model.active_window_id();
    let WindowId::Group(chat_id) = window_id else {
        model.add_error_message(MessageContent::Text(
            "You must be in a group window to whisper.".to_owned(),
        ));
        return vec![];
    };
    let peers = model
        .domain
        .conversations
        .get(&window_id)
        .map(|conv| conv.peers.as_slice())
        .unwrap_or_default();
    let found = (1..args.len()).find_map(|n| {
        let target = args[..n].join(" ");
        peers
            .iter()
            .find(|p| p.name == target || crate::utils::encode_hex(&p.id.0.0) == target)
            .map(|p| (p.id.0, n))
    });
    let Some((pk, n)) = found else {
        model.add_error_message(MessageContent::Text(
            "Usage: /whisper <name|public_key> <message>, to a peer in this group".to_owned(),
        ));
        return vec![];
    };
    let text = args[n..].join(" ");
    let prefix = format!("/whisper {} ", args[..n].join(" "));
    if crate::update::refuse_blocked(model, &prefix, &text) {
        return vec![];
    }
    let (internal_id, msg) =
        model.add_outgoing_private_message(chat_id, pk, MessageType::Normal, text.clone());
    let mut cmds = model.record(window_id, &msg);
    cmds.extend(crate::update::send_pending(
        model,
        window_id,
        internal_id,
        MessageType::Normal,
        text.into_bytes(),
    ));
    cmds
}

fn handle_ignore_command(model: &mut Model, args: &[&str], ignore: bool) -> Vec<Cmd> {
    if args.is_empty() {
        let cmd = if ignore { "/ignore" } else { "/unignore" };
        model.add_error_message(MessageContent::Text(format!(
            "Usage: {} <name|public_key>",
            cmd
        )));
        return vec![];
    }

    let target = args.join(" ");
    let window_id = model.active_window_id();
    let WindowId::Group(chat_id) = window_id else {
        model.add_error_message(MessageContent::Text(
            "You must be in a group window to ignore someone.".to_owned(),
        ));
        return vec![];
    };

    let Some(conv) = model.domain.conversations.get_mut(&window_id) else {
        return vec![];
    };

    let peer_info = conv
        .peers
        .iter_mut()
        .find(|p| p.name == target || crate::utils::encode_hex(&p.id.0.0) == target);

    let (pk, name, is_ignored) = if let Some(peer) = peer_info {
        let pk = peer.id.0;
        let new_state = ignore;

        if peer.is_ignored == new_state {
            let msg = if new_state {
                format!("Already ignoring {}", peer.name)
            } else {
                format!("Already not ignoring {}", peer.name)
            };
            model.add_info_message(MessageContent::Text(msg));
            return vec![];
        }

        peer.is_ignored = new_state;
        if peer.is_ignored {
            conv.ignored_peers.insert(pk);
        } else {
            conv.ignored_peers.remove(&pk);
        }
        (pk, peer.name.clone(), peer.is_ignored)
    } else {
        model.add_error_message(MessageContent::Text(format!("Peer not found: {}", target)));
        return vec![];
    };

    let status_msg = if is_ignored {
        format!("Now ignoring {}", name)
    } else {
        format!("Stopped ignoring {}", name)
    };
    model.add_status_message(MessageContent::Text(status_msg));
    vec![Cmd::Tox(ToxAction::SetGroupPeerIgnore(
        chat_id, pk, is_ignored,
    ))]
}

fn complete_ignore_command(model: &Model, args: &[&str]) -> Vec<(String, String)> {
    let window_id = model.active_window_id();
    let mut candidates = Vec::new();
    if let Some(conv) = model.domain.conversations.get(&window_id) {
        let prefix = args.join(" ");
        for peer in &conv.peers {
            if peer.name.starts_with(&prefix) {
                candidates.push((peer.name.clone(), "Peer".to_string()));
            }
            let pk_str = crate::utils::encode_hex(&peer.id.0.0);
            if pk_str.starts_with(&prefix) {
                candidates.push((pk_str, format!("Peer: {}", peer.name)));
            }
        }
    }
    candidates
}
