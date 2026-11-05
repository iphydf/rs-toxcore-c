#![deny(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::let_underscore_must_use,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unused_result_ok,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::wildcard_enum_match_arm
)]
#![forbid(unsafe_code)]
use clap::Parser;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error, info};

use toxcore::tox::events::Event;
use toxcore::tox::{
    ConferenceNumber, GroupNumber, Options, ProxyType, SavedataType, Tox, encryptsave,
};
use toxcore::types::{
    ConferencePeerNumber, ConferenceType, Connection, FriendNumber, GroupPeerNumber, MessageType,
    Port, PublicKey,
};

mod plugin;
mod plugins;

use plugin::{CommandContext, CommandSource, Plugin, the_conference, the_group};
use plugins::{Echo, Forwarder, GitHub};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    savefile: Option<String>,
    #[arg(long)]
    password: Option<String>,
    #[arg(long, default_value = "ToxGroupBot")]
    nick: String,
    #[arg(long, default_value = "Tox Group Bot")]
    status_message: String,
    #[arg(long, default_value = "https://nodes.tox.chat/json")]
    nodes_url: String,
    #[arg(long, default_value = "tools/toktok-backup")]
    github_path: String,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    tor: bool,
    /// Enable UDP. Off by default (production runs TCP-over-Tor); turn on for a
    /// clearnet/local lab, optionally alongside `--tor false`.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    udp: bool,
    /// Public key of the friend that the bot takes commands and invites from.
    #[arg(
        long,
        default_value = "ED8A3FF5C756546A912EAABD0EE9381ABA9C47F18AF24C4725073441A84F3A27",
        value_parser = parse_key
    )]
    admin: PublicKey,
    /// Bootstrap and TCP relay node, as `HOST:PORT:HEXPK`. Can be given
    /// multiple times. If given, the bot doesn't fetch `--nodes-url`, so it can
    /// run offline against a local node.
    #[arg(long = "bootstrap-node", value_name = "HOST:PORT:HEXPK")]
    bootstrap_nodes: Vec<String>,
}

enum BotEvent {
    SelfConnectionStatus(Connection),
    FriendRequest(PublicKey, String),
    FriendConnectionStatus(FriendNumber, Connection),
    FriendMessage(FriendNumber, MessageType, String),
    GroupMessage(GroupNumber, GroupPeerNumber, MessageType, String),
    ConferenceMessage(ConferenceNumber, ConferencePeerNumber, MessageType, String),
    ConferenceInvite(FriendNumber, ConferenceType, Vec<u8>),
    GroupInvite(FriendNumber, Vec<u8>),
}

struct GroupBot {
    tox: Tox,
    plugins: Vec<Box<dyn Plugin>>,
    savefile: Option<PathBuf>,
    password: Option<String>,
    admin: PublicKey,
}

/// Parses a public key in hex for `--admin`.
fn parse_key(hex: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(hex).map_err(|e| e.to_string())?;
    let key = <[u8; 32]>::try_from(bytes).map_err(|_| "a public key is 32 bytes".to_owned())?;
    Ok(PublicKey(key))
}

/// Decodes text from peers. Tox gives us text as bytes.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "the bot ignores other events"
)]
fn bot_event(event: &Event) -> Option<BotEvent> {
    match event {
        Event::SelfConnectionStatus(e) => {
            Some(BotEvent::SelfConnectionStatus(e.connection_status()))
        }
        Event::FriendRequest(e) => Some(BotEvent::FriendRequest(e.public_key(), text(e.message()))),
        Event::FriendConnectionStatus(e) => Some(BotEvent::FriendConnectionStatus(
            e.friend_number(),
            e.connection_status(),
        )),
        Event::FriendMessage(e) => Some(BotEvent::FriendMessage(
            e.friend_number(),
            e.message_type(),
            text(e.message()),
        )),
        Event::GroupMessage(e) => Some(BotEvent::GroupMessage(
            e.group_number(),
            e.peer_number(),
            e.message_type(),
            text(e.message()),
        )),
        Event::ConferenceMessage(e) => Some(BotEvent::ConferenceMessage(
            e.conference_number(),
            e.peer_number(),
            e.message_type(),
            text(e.message()),
        )),
        Event::ConferenceInvite(e) => Some(BotEvent::ConferenceInvite(
            e.friend_number(),
            e.conference_type(),
            e.cookie().to_vec(),
        )),
        Event::GroupInvite(e) => Some(BotEvent::GroupInvite(
            e.friend_number(),
            e.invite_data().to_vec(),
        )),
        _ => None,
    }
}

impl GroupBot {
    fn new(tox: Tox, args: &Args, savefile: Option<PathBuf>) -> Self {
        let plugins: Vec<Box<dyn Plugin>> = vec![
            Box::new(Forwarder),
            Box::new(Echo),
            Box::new(GitHub::new(PathBuf::from(&args.github_path))),
        ];

        Self {
            tox,
            plugins,
            savefile,
            password: args.password.clone(),
            admin: args.admin,
        }
    }

    fn save(&self) -> Result<(), Box<dyn Error>> {
        if let Some(path) = &self.savefile {
            let mut data = self.tox.savedata();
            if let Some(password) = &self.password {
                data = encryptsave::encrypt(&data, password.as_bytes())?;
            }
            fs::write(path, data)?;
        }
        Ok(())
    }

    fn is_admin(&self, pk: &PublicKey) -> bool {
        *pk == self.admin
    }

    /// Returns true if the friend is the admin.
    fn is_admin_friend(&self, friend: FriendNumber) -> bool {
        self.tox
            .friend(friend)
            .public_key()
            .is_ok_and(|pk| self.is_admin(&pk))
    }

    async fn handle_command(&mut self, context: &CommandContext, message: &str) -> Option<String> {
        let command = message.strip_prefix('!')?;
        let parts: Vec<String> = command.split_whitespace().map(|s| s.to_string()).collect();
        let (cmd, args) = parts.split_first()?;

        match cmd.as_str() {
            "save" => {
                if !self.is_admin(&context.sender_pk) {
                    return Some("You must be an admin to use this command.".to_string());
                }
                if let Err(e) = self.save() {
                    return Some(format!("Error saving: {}", e));
                }
                return Some("State saved.".to_string());
            }
            "nick" => {
                if !self.is_admin(&context.sender_pk) {
                    return Some("You must be an admin to use this command.".to_string());
                }
                if args.is_empty() {
                    return Some("Usage: !nick <nickname>".to_string());
                }
                let new_nick = args.join(" ");
                {
                    let tox = &self.tox;
                    if let Err(e) = tox.set_name(new_nick.as_bytes()) {
                        error!("Failed to set nick: {}", e);
                    }
                    if let Some(group) = the_group(tox)
                        && let Err(e) = group.self_set_name(new_nick.as_bytes())
                    {
                        error!("Failed to set group nick: {}", e);
                    }
                }
                return Some(format!("Nickname set to {}", new_nick));
            }
            "leave" => {
                if !self.is_admin(&context.sender_pk) {
                    return Some("You must be an admin to use this command.".to_string());
                }
                {
                    let tox = &self.tox;
                    if let Some(conference) = the_conference(tox)
                        && let Err(e) = conference.delete()
                    {
                        error!("Failed to delete conference: {}", e);
                    }
                    if let Some(group) = the_group(tox)
                        && let Err(e) = group.leave(b"Goodbye!")
                    {
                        error!("Failed to leave group: {}", e);
                    }
                }
                return Some("Left the conference and the group.".to_string());
            }
            _ => {}
        }

        for plugin in &mut self.plugins {
            if plugin.name() == cmd || (cmd == "gh" && plugin.name() == "gh") {
                match plugin.on_command(&self.tox, context, args) {
                    Ok(Some(reply)) => return Some(reply),
                    Ok(None) => {}
                    Err(e) => return Some(format!("Error in plugin {}: {}", plugin.name(), e)),
                }
            }
        }

        None
    }

    async fn send_reply(&self, source: &CommandSource, message_type: MessageType, text: &str) {
        match source {
            CommandSource::Friend(friend_number) => {
                if let Err(e) = self
                    .tox
                    .friend(*friend_number)
                    .send_message(message_type, text.as_bytes())
                {
                    error!("Failed to send friend message: {}", e);
                }
            }
            CommandSource::Group(group_number) => {
                if let Err(e) = self
                    .tox
                    .group(*group_number)
                    .send_message(message_type, text.as_bytes())
                {
                    error!("Failed to send group message: {}", e);
                }
            }
            CommandSource::Conference(conference_number) => {
                if let Err(e) = self
                    .tox
                    .conference(*conference_number)
                    .send_message(message_type, text.as_bytes())
                {
                    error!("Failed to send conference message: {}", e);
                }
            }
        }
    }

    async fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<(), Box<dyn Error>> {
        {
            let tox = &self.tox;
            match the_conference(tox) {
                Some(c) => info!("The conference is {}.", c.number()),
                None => error!("The profile needs just one conference to invite friends to."),
            }
            match the_group(tox) {
                Some(g) => info!("The group is {}.", g.number()),
                None => error!("The profile needs just one group to invite friends to."),
            }
        }
        let mut last_save = Instant::now();
        let mut loop_count = 0;
        let mut last_loop_report = Instant::now();

        while !shutdown.load(Ordering::SeqCst) {
            loop_count += 1;
            let now = Instant::now();
            if now.duration_since(last_loop_report) > Duration::from_secs(1) {
                if loop_count > 1000 {
                    error!("Tight loop detected: {} iterations in 1s", loop_count);
                }
                loop_count = 0;
                last_loop_report = now;
            }

            let mut bot_events = Vec::new();

            if let Ok(events) = self.tox.events() {
                for event in &events {
                    for plugin in &mut self.plugins {
                        if let Err(e) = plugin.on_event(&self.tox, &event) {
                            error!("Plugin {} error: {}", plugin.name(), e);
                        }
                    }

                    bot_events.extend(bot_event(&event));
                }
            }

            for event in bot_events {
                match event {
                    BotEvent::SelfConnectionStatus(status) => {
                        info!("Connection status: {:?}", status);
                    }
                    BotEvent::FriendRequest(pk, message) => {
                        info!(
                            "Friend request from: {} with message: {}",
                            hex::encode(pk.0),
                            message
                        );
                        if let Err(e) = self.tox.friend_add_norequest(&pk) {
                            error!("Failed to accept friend request: {}", e);
                        }
                        if let Err(e) = self.save() {
                            error!("Failed to save state after friend request: {}", e);
                        }
                    }
                    BotEvent::FriendConnectionStatus(friend_number, status) => {
                        debug!("Friend {} status: {:?}", friend_number, status);
                        if status != Connection::None {
                            let tox = &self.tox;
                            let friend = tox.friend(friend_number);
                            debug!(
                                "Inviting friend {} to the conference and group",
                                friend_number
                            );

                            if let Some(conference) = the_conference(tox)
                                && let Err(e) = conference.invite(&friend)
                            {
                                error!(
                                    "Failed to invite friend {} to the conference: {}",
                                    friend_number, e
                                );
                            }
                            if let Some(group) = the_group(tox)
                                && let Err(e) = group.invite_friend(&friend)
                            {
                                error!(
                                    "Failed to invite friend {} to the group: {}",
                                    friend_number, e
                                );
                            }
                        }
                    }
                    BotEvent::FriendMessage(friend_number, message_type, message) => {
                        let sender_pk = self.tox.friend(friend_number).public_key().ok();
                        if let Some(pk) = sender_pk {
                            let context = CommandContext {
                                source: CommandSource::Friend(friend_number),
                                sender_pk: pk,
                            };
                            if let Some(reply) = self.handle_command(&context, &message).await {
                                self.send_reply(&context.source, message_type, &reply).await;
                            }
                        }
                    }
                    BotEvent::GroupMessage(group_number, peer_id, message_type, message) => {
                        if message.starts_with('!') {
                            let (pk, peer_name) = {
                                let tox = &self.tox;
                                let group = tox.group(group_number);
                                (
                                    group.peer_public_key(peer_id).ok(),
                                    group.peer_name(peer_id).unwrap_or_default(),
                                )
                            };
                            if let Some(pk) = pk {
                                let context = CommandContext {
                                    source: CommandSource::Group(group_number),
                                    sender_pk: pk,
                                };
                                if let Some(reply) = self.handle_command(&context, &message).await {
                                    let formatted_reply =
                                        format!("{}: {}", text(&peer_name), reply);
                                    self.send_reply(
                                        &context.source,
                                        message_type,
                                        &formatted_reply,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    BotEvent::ConferenceMessage(
                        conference_number,
                        peer_number,
                        message_type,
                        message,
                    ) => {
                        if message.starts_with('!') {
                            let (ours, pk, peer_name) = {
                                let tox = &self.tox;
                                let conf = tox.conference(conference_number);
                                (
                                    conf.peer_number_is_ours(peer_number).unwrap_or(false),
                                    conf.peer_public_key(peer_number).ok(),
                                    conf.peer_name(peer_number).unwrap_or_default(),
                                )
                            };
                            if ours {
                                continue;
                            }
                            if let Some(pk) = pk {
                                let context = CommandContext {
                                    source: CommandSource::Conference(conference_number),
                                    sender_pk: pk,
                                };
                                if let Some(reply) = self.handle_command(&context, &message).await {
                                    let formatted_reply =
                                        format!("{}: {}", text(&peer_name), reply);
                                    self.send_reply(
                                        &context.source,
                                        message_type,
                                        &formatted_reply,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    BotEvent::ConferenceInvite(friend_number, _type, cookie) => {
                        if self.is_admin_friend(friend_number) {
                            let tox = &self.tox;
                            if let Err(e) = tox.conference_join(&tox.friend(friend_number), &cookie)
                            {
                                error!("Failed to join conference: {}", e);
                            }
                        }
                    }
                    BotEvent::GroupInvite(friend_number, invite_data) => {
                        if self.is_admin_friend(friend_number) {
                            let tox = &self.tox;
                            if let Err(e) = tox.group_invite_accept(
                                &tox.friend(friend_number),
                                &invite_data,
                                tox.name().as_slice(),
                                &[],
                            ) {
                                error!("Failed to accept group invite: {}", e);
                            }
                        }
                    }
                }
            }

            if now.duration_since(last_save) > Duration::from_secs(600) {
                if let Err(e) = self.save() {
                    error!("Failed to save state during periodic save: {}", e);
                }
                last_save = now;
            }

            let tox_interval = self.tox.iteration_interval();
            let sleep_until = now + Duration::from_millis(u64::from(tox_interval));
            let sleep_duration = sleep_until.saturating_duration_since(Instant::now());

            if !sleep_duration.is_zero() {
                tokio::time::sleep(sleep_duration).await;
            }
        }

        self.save()?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();

    let mut opts = Options::new()?;
    opts.set_experimental_owned_data(true);
    opts.set_experimental_disable_dns(true);
    opts.set_experimental_groups_persistence(true);
    opts.set_local_discovery_enabled(false);
    opts.set_udp_enabled(args.udp);

    if args.tor {
        opts.set_proxy_type(ProxyType::Socks5);
        opts.set_proxy_host(nodes::TOR_PROXY.0)?;
        opts.set_proxy_port(Port(nodes::TOR_PROXY.1));
    }

    let savefile = args.savefile.clone().or_else(|| {
        std::env::var("BUILD_WORKSPACE_DIRECTORY")
            .ok()
            .map(|base| format!("{}/rs-toxcore-c/apps/groupbot/groupbot.tox", base))
    });

    if let Some(savefile) = &savefile
        && Path::new(savefile).exists()
    {
        let mut data = fs::read(savefile)?;
        if encryptsave::is_data_encrypted(&data) {
            if let Some(password) = &args.password {
                data = encryptsave::decrypt(&data, password.as_bytes())?;
            } else {
                return Err("Password required to decrypt save data".into());
            }
        }
        opts.set_savedata_type(SavedataType::ToxSave);
        opts.set_savedata_data(&data)?;
    }

    let tox = Tox::new(opts)?;
    if tox.name().is_empty() {
        tox.set_name(args.nick.as_bytes())?;
    }
    if tox.status_message().is_empty() {
        tox.set_status_message(args.status_message.as_bytes())?;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    info!("Bot ID: {}", hex::encode(tox.address().0));

    let nodes = if args.bootstrap_nodes.is_empty() {
        nodes::discover(&args.nodes_url, args.tor, args.udp).await
    } else {
        let specs = args
            .bootstrap_nodes
            .iter()
            .filter_map(|spec| match nodes::parse(spec) {
                Ok(node) => Some(node),
                Err(e) => {
                    error!("Ignoring --bootstrap-node {spec:?}: {e}");
                    None
                }
            })
            .collect();
        nodes::resolve(specs, args.tor).await
    };
    nodes::bootstrap(&tox, &nodes);

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_ctrlc = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("\nShutting down...");
            shutdown_ctrlc.store(true, Ordering::SeqCst);
        }
    });

    let mut bot = GroupBot::new(tox, &args, savefile.map(PathBuf::from));
    bot.run(shutdown).await?;

    Ok(())
}
