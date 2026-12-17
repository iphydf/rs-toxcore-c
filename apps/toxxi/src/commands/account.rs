use crate::completion::{complete_devices, complete_people};
use crate::model::{Model, Windows};
use tox_client::model::{MessageContent, WindowId};
use tox_client::msg::{Cmd, IOAction, ToxAction};
use tox_client::sync::devices;
use tox_client::sync::pairing::VALID_FOR;
use tox_client::utils::short_key;
use toxcore::tox::UserStatus;
use toxcore::types::PublicKey;

use super::CommandDef;

pub const COMMANDS: &[CommandDef] = &[
    CommandDef {
        name: "nick",
        args: (None, "[name]"),
        desc: (None, "Set or show your name"),
        exec: |model, args| {
            if args.is_empty() {
                model.add_info_message(MessageContent::Text(format!(
                    "Your current name: {}",
                    model.domain.self_name
                )));
                return vec![];
            }
            let name = args.join(" ");
            let active_id = model.active_window_id();
            if let WindowId::Group(chat_id) = active_id {
                model.add_status_message(MessageContent::Text(format!(
                    "Group nickname set to: {}",
                    name
                )));
                if let Some(conv) = model.domain.conversations.get_mut(&active_id) {
                    conv.self_name = Some(name.clone());
                }
                vec![Cmd::Tox(ToxAction::SetGroupNickname(chat_id, name))]
            } else if matches!(active_id, WindowId::Console | WindowId::Files) {
                model.add_status_message(MessageContent::Text(format!("Name set to: {}", name)));
                tox_client::update::set_name(model, name)
            } else {
                // Only groups have per-group nicknames; anywhere else, set the
                // account name.
                model.add_status_message(MessageContent::Text(format!("Name set to: {}", name)));
                tox_client::update::set_name(model, name)
            }
        },
        complete: None,
    },
    CommandDef {
        name: "status",
        args: (None, "[msg]"),
        desc: (None, "Set or show status message"),
        exec: |model, args| {
            if args.is_empty() {
                model.add_info_message(MessageContent::Text(format!(
                    "Your current status: {}",
                    model.domain.self_status_message
                )));
                return vec![];
            }
            let msg = args.join(" ");
            model.add_status_message(MessageContent::Text("Status updated".to_owned()));
            tox_client::update::set_status_message(model, msg)
        },
        complete: None,
    },
    CommandDef {
        name: "nospam",
        args: (None, "[new|<8 hex digits>]"),
        desc: (
            None,
            "Show or change your nospam value to stop requests to your old Tox ID",
        ),
        exec: |model, args| {
            let id = &model.domain.tox_id.0;
            let current = u32::from_be_bytes([id[32], id[33], id[34], id[35]]);
            let nospam = match args.first().map(|arg| arg.to_lowercase()) {
                None => {
                    model.add_info_message(MessageContent::Text(format!(
                        "Nospam: {current:08X}. /nospam new changes it."
                    )));
                    return vec![];
                }
                Some(arg) if arg == "new" => rand::random(),
                Some(arg) => match u32::from_str_radix(&arg, 16) {
                    Ok(nospam) if arg.len() == 8 && arg.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        nospam
                    }
                    _ => {
                        model.add_error_message(MessageContent::Text(
                            "Usage: /nospam [new|<8 hex digits>]".to_owned(),
                        ));
                        return vec![];
                    }
                },
            };
            model.add_status_message(MessageContent::Text(format!(
                "Nospam set to {:08X}: friend requests to your old Tox ID no longer arrive.",
                nospam
            )));
            vec![Cmd::Tox(ToxAction::SetNospam(nospam))]
        },
        complete: None,
    },
    CommandDef {
        name: "status_type",
        args: (None, "<online|away|busy>"),
        desc: (None, "Set status type"),
        exec: |model, args| {
            if args.is_empty() {
                model.add_error_message(MessageContent::Text(
                    "Usage: /status_type <online|away|busy>".to_owned(),
                ));
                return vec![];
            }
            let status = match args[0].to_lowercase().as_str() {
                "online" => UserStatus::None,
                "away" => UserStatus::Away,
                "busy" => UserStatus::Busy,
                _ => {
                    model.add_error_message(MessageContent::Text(
                        "Invalid status type. Options: online, away, busy".to_owned(),
                    ));
                    return vec![];
                }
            };
            let status_name = match status {
                UserStatus::None => "online",
                UserStatus::Away => "away",
                UserStatus::Busy => "busy",
            };
            model.domain.self_status_type = status;
            model.add_status_message(MessageContent::Text(format!(
                "Status type set to: {}",
                status_name
            )));
            vec![Cmd::Tox(ToxAction::SetStatusType(status))]
        },
        complete: Some(|_model, args| {
            if args.len() <= 1 {
                let prefix = args.first().unwrap_or(&"");
                let statuses = [
                    ("online", "Set status to online"),
                    ("away", "Set status to away"),
                    ("busy", "Set status to busy"),
                ];
                return statuses
                    .iter()
                    .filter(|(s, _)| s.starts_with(prefix))
                    .map(|(s, d)| (s.to_string(), d.to_string()))
                    .collect();
            }
            vec![]
        }),
    },
    CommandDef {
        name: "qr",
        args: (None, ""),
        desc: (None, "Show your Tox ID as a QR code"),
        exec: |model, _args| {
            model.ui.qr = Some(model.domain.tox_id.to_string());
            vec![]
        },
        complete: None,
    },
    CommandDef {
        name: "link",
        args: (None, "<link from /device pair>"),
        desc: (
            None,
            "Link this empty profile as a device to an existing toxxi account",
        ),
        exec: |model, args| match args {
            [link] => tox_client::sync::linked::link(model, link).unwrap_or_else(|problem| {
                model.add_error_message(MessageContent::Text(format!("Can't link: {problem}")));
                vec![]
            }),
            _ => {
                model.add_error_message(MessageContent::Text(
                    "Usage: /link <link from /device pair>".to_owned(),
                ));
                vec![]
            }
        },
        complete: None,
    },
    CommandDef {
        name: "device",
        args: (
            Some("pair | allow <friend> | remove <device> | list | map | name [name]"),
            "pair | allow <friend> | remove <device> | list | map | name [name]",
        ),
        desc: (None, "Manage the devices that can sync this account"),
        exec: device,
        complete: Some(|model, args| match args {
            [] | [_] => {
                let prefix = args.first().unwrap_or(&"");
                [
                    ("pair", "Show a link for a new device"),
                    ("allow", "Let a friend sync this account"),
                    ("remove", "Stop a device syncing this account"),
                    ("list", "List the devices"),
                    ("map", "Show which apps hold which accounts"),
                    ("name", "Name this device"),
                ]
                .iter()
                .filter(|(s, _)| s.starts_with(prefix))
                .map(|(s, d)| (s.to_string(), d.to_string()))
                .collect()
            }
            ["allow", prefix] => complete_people(model, prefix),
            ["remove", prefix] => complete_devices(model, prefix),
            _ => vec![],
        }),
    },
];

fn device(model: &mut Model, args: &[&str]) -> Vec<Cmd> {
    let friend_name = |model: &Model, pk: &PublicKey| {
        model
            .domain
            .friends
            .contains_key(pk)
            .then(|| model.friend_name(pk))
    };
    match args {
        ["list"] => {
            let mut list = vec!["--- Devices ---".to_owned()];
            for device in devices::list(model) {
                let role = match (device.home, device.this) {
                    (true, true) => " (home, this one)",
                    (true, false) => " (home)",
                    (false, true) => " (this one)",
                    (false, false) => "",
                };
                list.push(format!(
                    "{}{role}: {} {}",
                    device.what(),
                    devices::when(model, device.online),
                    device.key
                ));
            }
            model.add_info_message(MessageContent::List(list));
            vec![]
        }
        ["map"] => {
            let clients = devices::map(model);
            let mut list = vec!["--- Accounts ---".to_owned()];
            let mut host = None;
            for client in &clients {
                if host != Some(&client.host) {
                    list.push(client.host.clone());
                    host = Some(&client.host);
                }
                let accounts: Vec<String> = client
                    .accounts
                    .iter()
                    .map(|held| {
                        let name = if held.name.is_empty() {
                            short_key(&held.account)
                        } else {
                            held.name.clone()
                        };
                        match &held.home_runs {
                            _ if held.home => format!("{name} (home)"),
                            Some((app, host)) => format!("{name} → {app} on {host}"),
                            None => format!("{name} (linked)"),
                        }
                    })
                    .collect();
                let what = if client.os.is_empty() {
                    client.app.clone()
                } else {
                    format!("{}, {}", client.app, client.os)
                };
                list.push(format!("  {what}: {}", accounts.join(", ")));
            }
            match devices::list(model).len() - clients.len() {
                0 => {}
                1 => list.push("1 device didn't say what it is.".to_owned()),
                n => list.push(format!("{n} devices didn't say what they are.")),
            }
            model.add_info_message(MessageContent::List(list));
            vec![]
        }
        ["pair"] => {
            let link = tox_client::sync::linked::pair_link(model);
            model.add_status_message(MessageContent::Text(format!(
                "Open this on the new device within {} minutes: {}",
                VALID_FOR.as_secs() / 60,
                link
            )));
            model.ui.qr = Some(link);
            vec![]
        }
        [action @ ("allow" | "remove"), id] => {
            let allow = *action == "allow";
            // An older version may have left a device without a friend. The
            // key names such a device.
            let prefix = id.to_lowercase();
            let devices: Vec<PublicKey> = model
                .config
                .sync_devices
                .iter()
                .filter(|pk| tox_client::utils::encode_hex(&pk.0).starts_with(&prefix))
                .copied()
                .collect();
            let pk = match devices.as_slice() {
                [pk] if !allow => *pk,
                _ => match super::friend_arg(model, id) {
                    Some(pk) => pk,
                    None => return vec![],
                },
            };
            let name = friend_name(model, &pk).unwrap_or_else(|| pk.to_string());
            model.add_status_message(MessageContent::Text(if allow {
                format!("{} can now sync this account.", name)
            } else {
                format!("{} can no longer sync this account.", name)
            }));
            tox_client::sync::set_device(model, pk, allow)
        }
        ["name", name @ ..] => {
            if model.config.home.is_none() {
                model.add_error_message(MessageContent::Text(
                    "Only linked profiles can set a custom device name.".to_owned(),
                ));
                return vec![];
            }
            // An empty name goes back to the host name.
            let chosen = Some(name.join(" ")).filter(|name| !name.is_empty());
            for config in [&mut model.config, &mut model.saved_config] {
                config.device_name = chosen.clone();
            }
            let name = tox_client::sync::linked::device_name(model);
            model.add_status_message(MessageContent::Text(format!(
                "Other linked devices now see this device as {name}."
            )));
            vec![
                Cmd::IO(IOAction::SaveConfig(model.saved_config.clone())),
                Cmd::Tox(ToxAction::SetDeviceName(name)),
            ]
        }
        _ => {
            model.add_error_message(MessageContent::Text(
                "Usage: /device pair | allow <friend> | remove <device> | list | name [name]"
                    .to_owned(),
            ));
            vec![]
        }
    }
}
