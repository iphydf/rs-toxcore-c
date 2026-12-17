use std::collections::HashSet;

use toxcore::types::PublicKey;

use crate::commands::COMMANDS;
use crate::model::{Model, Windows};
use crate::widgets::command_menu::find_fuzzy_indices;
use tox_client::model::{MessageContent, WindowId, mention_pattern};

pub fn complete_command_arguments(input: &str, model: &Model) -> Vec<(String, String)> {
    if !input.starts_with('/') {
        return vec![];
    }

    let parts: Vec<&str> = input.split_whitespace().collect();

    // The command menu completes command names: we only complete arguments.
    if parts.is_empty() || (parts.len() == 1 && !input.ends_with(' ')) {
        return vec![];
    }

    let cmd_name = parts[0].trim_start_matches('/');
    for c in COMMANDS.iter() {
        if c.name == cmd_name
            && let Some(complete_fn) = c.complete
        {
            let mut args: Vec<&str> = parts[1..].to_vec();
            if input.ends_with(' ') {
                args.push("");
            }
            return complete_fn(model, &args);
        }
    }

    vec![]
}

/// Returns the friends that a typed argument may mean, by name or key. Each
/// result has the short key to complete to and the friend name.
pub fn complete_friends(model: &Model, prefix: &str) -> Vec<(String, String)> {
    complete_keys(
        prefix,
        model
            .domain
            .friends
            .iter()
            .map(|(pk, info)| (*pk, info.name.clone())),
    )
}

/// Like [`complete_friends`], leaving out this account's devices: the friends
/// the sidebar lists as friends.
pub fn complete_people(model: &Model, prefix: &str) -> Vec<(String, String)> {
    complete_keys(
        prefix,
        model
            .domain
            .friends
            .iter()
            .filter(|(pk, _)| !tox_client::sync::is_device(&model.config, pk))
            .map(|(pk, info)| (*pk, info.name.clone())),
    )
}

/// Returns the devices of this account that a typed argument may mean, by name
/// or key, including a device that is no longer a friend.
pub fn complete_devices(model: &Model, prefix: &str) -> Vec<(String, String)> {
    complete_keys(
        prefix,
        model.config.sync_devices.iter().map(|pk| {
            let name = if model.domain.friends.contains_key(pk) {
                model.friend_name(pk)
            } else {
                "(not a friend)".to_owned()
            };
            (*pk, name)
        }),
    )
}

/// Returns the keys a typed argument may mean by name or hex key. The list is
/// sorted by name and key.
fn complete_keys(
    prefix: &str,
    keys: impl Iterator<Item = (PublicKey, String)>,
) -> Vec<(String, String)> {
    let prefix_lower = prefix.to_lowercase();
    let mut found: Vec<_> = keys
        .filter(|(pk, name)| {
            prefix.is_empty()
                || tox_client::utils::encode_hex(&pk.0).starts_with(&prefix_lower)
                || !find_fuzzy_indices(name, prefix).is_empty()
        })
        .map(|(pk, name)| (tox_client::utils::short_key(&pk), name))
        .collect();
    found.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    found
}

pub fn complete_text(input: &str, model: &Model) -> Vec<String> {
    // Complete the last word typed.
    let last_word = input.split_whitespace().last().unwrap_or("");
    if last_word.is_empty() {
        return vec![];
    }

    let mut candidates = Vec::new();

    if !last_word.is_empty() {
        let is_single_alphanumeric =
            last_word.len() == 1 && last_word.chars().next().is_some_and(char::is_alphanumeric);

        let mut seen_emojis = std::collections::HashSet::new();
        for &(name, emoji) in crate::emojis::EMOJIS {
            if is_single_alphanumeric && !name.to_lowercase().starts_with(&last_word.to_lowercase())
            {
                continue;
            }

            if name.to_lowercase().starts_with(&last_word.to_lowercase())
                && !model.config.hidden_emojis.iter().any(|h| h == emoji)
                && seen_emojis.insert(emoji)
            {
                // A single letter or digit doesn't complete the emoji names that
                // start with it: there are far too many.
                if is_single_alphanumeric
                    && name.len() > 1
                    && name.chars().next().is_some_and(char::is_alphanumeric)
                {
                    seen_emojis.remove(emoji);
                    continue;
                }

                candidates.push(emoji.to_string());
            }
        }
    }

    let (mut prioritised, mut other_emojis): (Vec<String>, Vec<String>) = candidates
        .into_iter()
        .partition(|emoji| crate::emojis::get_emoji_priority(emoji).is_some());
    prioritised.sort_by_key(|emoji| crate::emojis::get_emoji_priority(emoji));
    other_emojis.sort();

    let word = last_word.to_lowercase();
    let mut names: Vec<String> = Vec::new();
    for name in names_in_chat(model, model.active_window_id()) {
        if name.to_lowercase().starts_with(&word) && !names.contains(&name) {
            names.push(name);
        }
    }

    prioritised.extend(names);
    prioritised.extend(other_emojis);
    prioritised
}

/// Talks with someone count for this many messages.
const TALK_MESSAGES: usize = 50;

/// Returns the names in a chat in completion order. First come people we
/// talked with in the last [`TALK_MESSAGES`] messages: one of us named the
/// other, or wrote privately. Then other people who wrote, latest first, then
/// the rest by name. Our own name comes last.
fn names_in_chat(model: &Model, window_id: WindowId) -> Vec<String> {
    let friend = |pk: PublicKey| {
        model
            .domain
            .friends
            .get(&pk)
            .map(|info| (pk, info.name.clone()))
    };
    let conv = model.domain.conversations.get(&window_id);
    let (mut members, own_name): (Vec<(PublicKey, String)>, Option<String>) = match window_id {
        WindowId::Friend(pk) => (
            friend(pk).into_iter().collect(),
            Some(model.domain.self_name.clone()),
        ),
        WindowId::Group(_) | WindowId::Conference(_) => (
            conv.map(|conv| {
                conv.peers
                    .iter()
                    .map(|peer| (peer.id.0, peer.name.clone()))
                    .collect()
            })
            .unwrap_or_default(),
            Some(model.own_name(window_id)),
        ),
        WindowId::Console | WindowId::Logs | WindowId::Files => (
            model
                .domain
                .friends
                .keys()
                .filter_map(|pk| friend(*pk))
                .collect(),
            None,
        ),
    };
    members.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let messages = conv
        .map(|conv| conv.messages.as_slice())
        .unwrap_or_default();
    let patterns: Vec<_> = members
        .iter()
        .map(|(pk, name)| (*pk, mention_pattern(name)))
        .collect();
    let mut order: Vec<PublicKey> = Vec::new();
    for msg in messages.iter().rev().take(TALK_MESSAGES) {
        if msg.is_self {
            order.extend(msg.privately);
            if let MessageContent::Text(text) = &msg.content {
                order.extend(patterns.iter().filter_map(|(pk, pattern)| {
                    pattern
                        .as_ref()
                        .is_some_and(|re| re.is_match(text))
                        .then_some(*pk)
                }));
            }
        } else if msg.highlighted || msg.privately.is_some() {
            order.extend(msg.sender_pk);
        }
    }
    order.extend(
        messages
            .iter()
            .rev()
            .filter(|msg| !msg.is_self)
            .filter_map(|msg| msg.sender_pk),
    );
    order.extend(members.iter().map(|(pk, _)| *pk));

    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for pk in order {
        if seen.insert(pk)
            && let Some((_, name)) = members.iter().find(|(member, _)| *member == pk)
        {
            names.push(name.clone());
        }
    }
    names.extend(own_name);
    names
}

pub fn get_replacement(original_input: &str, candidate: &str) -> String {
    if original_input.starts_with('/') {
        let parts: Vec<&str> = original_input.split_whitespace().collect();

        // Completing the command itself
        if (parts.len() <= 1 && !original_input.ends_with(' ')) || original_input == "/" {
            return format!("{} ", candidate);
        }

        // Completing an argument
        if let Some(last_space_idx) = original_input.rfind(' ') {
            let (prefix, _) = original_input.split_at(last_space_idx + 1);
            return format!("{}{}", prefix, candidate);
        }
    }

    // Replace the last word.
    if let Some(last_space_idx) = original_input.rfind(' ') {
        let (prefix, _) = original_input.split_at(last_space_idx + 1);
        format!("{}{}", prefix, candidate)
    } else {
        if !original_input.starts_with('/') && !crate::emojis::is_emoji(candidate) {
            return format!("{}: ", candidate);
        }
        candidate.to_owned()
    }
}

pub fn get_start_position(input: &str) -> usize {
    if input.starts_with('/') {
        let parts: Vec<&str> = input.split_whitespace().collect();

        // Completing the command itself
        if (parts.len() <= 1 && !input.ends_with(' ')) || input == "/" {
            return 0;
        }

        // Completing an argument
        if let Some(last_space_idx) = input.rfind(' ') {
            return last_space_idx + 1;
        }
    }

    // Replace the last word.
    if let Some(last_space_idx) = input.rfind(' ') {
        last_space_idx + 1
    } else {
        0
    }
}
