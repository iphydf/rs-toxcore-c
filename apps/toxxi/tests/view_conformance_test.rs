//! Runs the view cases of `sync/conformance/view.json` and `view_random.json`
//! against toxxi's model.
//! Every client runs them, so that all clients show chats alike.

use serde_json::{Value as J, json};
use tox_client::model::{FriendInfo, MessageContent, MessageStatus, WindowId};
use tox_client::sync::event::{Content, EventId};
use tox_client::utils::{decode_hex, parse_hex};
use toxcore::tox::Connection;
use toxcore::types::{GroupChatId, PublicKey};
use toxxi::model::Model;
use toxxi::ui::shown_status;
use toxxi::widgets::MessageStatus as WidgetStatus;
use toxxi_testing::network::model;

fn b32(j: &J) -> [u8; 32] {
    parse_hex(j.as_str().unwrap()).unwrap()
}

/// Opens the chat of the case in a new toxxi.
fn opened(file: &J, case: &J) -> (Model, WindowId) {
    let mut m = model("Me", PublicKey(b32(&file["keys"]["me"])));
    let chat = &case["chat"];
    let window = if let Some(friend) = chat.get("friend") {
        let pk = PublicKey(b32(friend));
        m.domain.friends.insert(
            pk,
            FriendInfo {
                name: "Friend".to_owned(),
                public_key: Some(pk),
                status_message: String::new(),
                connection: Connection::Udp,
                is_typing: false,
                last_online: None,
            },
        );
        WindowId::Friend(pk)
    } else {
        WindowId::Group(GroupChatId(b32(&chat["group"])))
    };
    m.ensure_window(window);
    for event in case["events"].as_array().unwrap() {
        let bytes = decode_hex(event["bytes"].as_str().unwrap()).unwrap();
        m.events.insert(&bytes).unwrap();
    }
    m.show_history(window);
    (m, window)
}

/// Lists the chat's messages and files as entries of the cases.
fn view(m: &Model, window: WindowId) -> J {
    let messages = &m.domain.conversations[&window].messages;
    let lines: Vec<&str> = messages
        .iter()
        .filter(|msg| msg.is_system())
        .filter_map(|msg| msg.content.as_text())
        .collect();
    let reason = |id: EventId| {
        m.events
            .graph(&m.events.get(&id).unwrap().graph)
            .iter()
            .find_map(|(_, e)| match &e.content {
                Content::Refused { event, reason } if *event == id => Some(reason.clone()),
                _ => None,
            })
    };
    let entries: Vec<J> = messages
        .iter()
        .filter(|msg| !msg.is_system())
        .map(|msg| {
            let (kind, text) = match &msg.content {
                MessageContent::FileTransfer { name, .. } => ("file", name.clone()),
                content => ("text", content.as_text().unwrap_or_default().to_owned()),
            };
            let state = match shown_status(window, msg) {
                WidgetStatus::Sending => "pending",
                WidgetStatus::Sent => "sent",
                WidgetStatus::Delivered if msg.is_self => "delivered",
                WidgetStatus::Delivered => "received",
                WidgetStatus::Failed => "failed",
                WidgetStatus::System => unreachable!("notices aren't entries"),
            };
            let mut entry =
                json!({"kind": kind, "text": text, "mine": msg.is_self, "state": state});
            if msg.status == MessageStatus::Failed {
                let recorded = m.message_events[&(window, msg.internal_id)];
                if let Some(reason) = reason(recorded.id)
                    && lines.contains(&reason.as_str())
                {
                    entry["reason"] = json!(reason);
                }
            }
            entry
        })
        .collect();
    J::Array(entries)
}

fn check(text: &str) {
    let file: J = serde_json::from_str(text).unwrap();
    let mut failures = Vec::new();
    for case in file["views"].as_array().unwrap() {
        let (m, window) = opened(&file, case);
        let actual = view(&m, window);
        if actual != case["view"] {
            failures.push(format!(
                "{} {}\n  expected {}\n  actual   {}",
                case["name"].as_str().unwrap(),
                case.get("story").map_or(String::new(), J::to_string),
                case["view"],
                actual
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn test_views() {
    check(include_str!("../../../sync/conformance/view.json"));
}

#[test]
fn test_random_views() {
    check(include_str!("../../../sync/conformance/view_random.json"));
}
