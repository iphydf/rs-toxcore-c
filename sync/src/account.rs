//! Account state derived from account graph events.

use std::collections::HashMap;

use tox_proto::{Kept, ToxSerialize, Variant};
use toxcore::types::PublicKey;

use crate::event::{ChatId, ChatKind, Content, EventId, GraphId, HeldAccount};
use crate::fact::{Facts, Subject, Value};
use crate::setting::{Scope, Setting};
use crate::store::EventStore;

/// Web Push endpoint for a device: target `url`, P-256 public `key`, and `auth`
/// secret used to encrypt push payloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PushEndpoint {
    pub url: String,
    pub key: Vec<u8>,
    pub auth: Vec<u8>,
    /// True if pushes contain a `Preview`.
    pub preview: bool,
}

/// Self-description of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Name of the client.
    pub app: String,
    /// Device name of a phone, or host name of a computer.
    pub host: String,
    pub os: String,
    /// All accounts of the client, including this one.
    pub accounts: Vec<HeldAccount>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Friend {
    pub wanted: bool,
    /// A friend request waiting for an answer.
    pub request: Option<String>,
}

/// Chat shown together with the chat `into`. `bot` is the key of the bot that
/// relays between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merge {
    pub bot: PublicKey,
    pub into: ChatId,
    pub into_bot: PublicKey,
}

/// Invite state after the last answer and the attempt of the home to join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteStatus {
    Pending,
    /// Join requested; waiting for the home device to complete it.
    Joining,
    Joined(ChatId),
    /// The home couldn't join it, because of a missing or wrong password if
    /// `needs_password`.
    Failed {
        needs_password: bool,
    },
    Declined,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub from: PublicKey,
    pub kind: ChatKind,
    pub name: String,
    pub invite: Vec<u8>,
    pub status: InviteStatus,
    /// The password the last answer to join gave.
    pub password: Option<String>,
    /// Chat joined by the home device, retained even if later lost in Tox.
    pub chat: Option<ChatId>,
}

impl Invite {
    /// Returns true if accepting this invite can still join the chat. Tox
    /// consumes an invite on the first join attempt, so a refused invite cannot
    /// be retried.
    pub fn is_open(&self) -> bool {
        match self.status {
            InviteStatus::Pending | InviteStatus::Joining => true,
            InviteStatus::Failed { .. } => self.chat.is_none(),
            InviteStatus::Joined(_) | InviteStatus::Declined => false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountState {
    /// The kept facts; live ones are only in sessions.
    pub facts: Facts,
    pub friends: HashMap<PublicKey, Friend>,
    pub merges: HashMap<ChatId, Merge>,
    /// Relay bot public key per target chat.
    pub relay_bots: HashMap<ChatId, PublicKey>,
    /// Per conversation, the rank and ID of the last event read.
    pub read: HashMap<GraphId, (u64, EventId)>,
    /// Settings indexed by scope and setting kind.
    pub settings: HashMap<Scope, HashMap<u32, Kept<Setting>>>,
    /// Invites indexed by `ChatInvite` event ID.
    pub invites: HashMap<EventId, Invite>,
    /// Device names by device key.
    pub devices: HashMap<PublicKey, String>,
    /// Registered Web Push endpoints by device key.
    pub push_endpoints: HashMap<PublicKey, PushEndpoint>,
    /// Device descriptions by device key.
    pub device_infos: HashMap<PublicKey, DeviceInfo>,
    /// Results of `NewChat` and `JoinChat` events (`None` if Tox refused),
    /// indexed by intent event ID.
    pub chats_joined: HashMap<EventId, Option<ChatId>>,
    /// Latest `Fact` or `Want` event ID per subject and value kind.
    pub last_said: HashMap<(Subject, u32), EventId>,
}

impl AccountState {
    /// Returns the state of the account graph `graph` in `store`. Events apply
    /// in rank order, so the last writer wins.
    #[cfg_attr(tokstyle, tokstyle::pure)]
    pub fn of(store: &EventStore, graph: &GraphId) -> Self {
        let mut state = Self::default();
        for (id, event) in store.by_rank(graph) {
            state.apply(id, &event.content);
        }
        state
    }

    /// Returns true if event `id` is the latest `Fact` or `Want` for `subject`
    /// and `value.kind()`, meaning no newer event overrides it.
    pub fn is_last_said(&self, subject: &Subject, value: &Value, id: &EventId) -> bool {
        self.last_said.get(&(*subject, value.kind())) == Some(id)
    }

    /// The setting of `scope` of `T`'s kind.
    pub fn setting<T: Variant<Setting>>(&self, scope: &Scope) -> Option<&T> {
        T::of(self.settings.get(scope)?.get(&u32::from(T::KIND))?)
    }

    /// Returns the setting of kind `T` for `scope`, changed by `change`, ready
    /// to write. Fields that this version doesn't know stay as they came.
    pub fn edit<T: Variant<Setting> + ToxSerialize + Clone>(
        &self,
        scope: &Scope,
        change: impl FnOnce(&mut T),
    ) -> Option<Kept<Setting>> {
        let kept = self.settings.get(scope)?.get(&u32::from(T::KIND))?;
        let mut value = T::of(kept)?.clone();
        change(&mut value);
        kept.with(value).ok()
    }

    pub fn chats(&self) -> impl Iterator<Item = ChatId> + '_ {
        self.facts.subjects().filter_map(|subject| match subject {
            Subject::Chat(chat) if self.facts.of(subject).contains(&Value::Joined(true)) => {
                Some(*chat)
            }
            Subject::Account | Subject::Friend(_) | Subject::Chat(_) | Subject::Peer { .. } => None,
        })
    }

    /// Applies the event `id` with `content`, after all events of lower rank.
    #[cfg_attr(tokstyle, tokstyle::pure)]
    pub fn apply(&mut self, id: EventId, content: &Content) {
        match content {
            Content::Fact { subject, value } => {
                self.facts.set(*subject, value.clone());
                self.last_said.insert((*subject, value.kind()), id);
            }
            Content::Want { subject, value } => {
                self.last_said.insert((*subject, value.kind()), id);
            }
            Content::WantFriend { pk, .. } => {
                let friend = self.friends.entry(*pk).or_default();
                friend.wanted = true;
                friend.request = None;
            }
            Content::UnwantFriend { pk } => {
                let friend = self.friends.entry(*pk).or_default();
                friend.wanted = false;
                friend.request = None;
            }
            Content::ReadUpTo { graph, event, rank } => {
                let read = self.read.entry(*graph).or_insert((*rank, *event));
                *read = (*read).max((*rank, *event));
            }
            Content::FriendRequest { pk, message } => {
                self.friends.entry(*pk).or_default().request = Some(message.clone());
            }
            Content::MergeChat {
                chat,
                bot,
                into,
                into_bot,
                merged,
            } => {
                if *merged {
                    self.merges.insert(
                        *chat,
                        Merge {
                            bot: *bot,
                            into: *into,
                            into_bot: *into_bot,
                        },
                    );
                } else {
                    self.merges.remove(chat);
                }
            }
            Content::RelayBot { chat, bot, relays } => {
                if *relays {
                    self.relay_bots.insert(*chat, *bot);
                } else {
                    self.relay_bots.remove(chat);
                }
            }
            Content::Setting { scope, setting } => {
                self.settings
                    .entry(scope.clone())
                    .or_default()
                    .insert(setting.kind(), setting.clone());
            }
            Content::ClearSetting { scope, kind } => {
                if let Some(settings) = self.settings.get_mut(scope) {
                    settings.remove(kind);
                    if settings.is_empty() {
                        self.settings.remove(scope);
                    }
                }
            }
            Content::ChatInvite {
                from,
                kind,
                name,
                invite,
            } => {
                self.invites.insert(
                    id,
                    Invite {
                        from: *from,
                        kind: kind.clone(),
                        name: name.clone(),
                        invite: invite.clone(),
                        status: InviteStatus::Pending,
                        password: None,
                        chat: None,
                    },
                );
            }
            Content::AnswerInvite {
                invite,
                join,
                password,
            } => {
                if let Some(invite) = self.invites.get_mut(invite) {
                    invite.status = if *join {
                        InviteStatus::Joining
                    } else {
                        InviteStatus::Declined
                    };
                    invite.password = password.clone();
                }
            }
            Content::InviteJoined {
                invite,
                chat,
                needs_password,
            } => {
                if let Some(invite) = self.invites.get_mut(invite) {
                    invite.status = match chat {
                        Some(chat) => InviteStatus::Joined(*chat),
                        None => InviteStatus::Failed {
                            needs_password: *needs_password,
                        },
                    };
                    invite.chat = chat.or(invite.chat);
                }
            }
            Content::Device { pk, name } => {
                self.devices.insert(*pk, name.clone());
            }
            Content::DeviceGone { pk } => {
                self.devices.remove(pk);
                self.push_endpoints.remove(pk);
                self.device_infos.remove(pk);
            }
            Content::PushEndpoint {
                device,
                url,
                key,
                auth,
                preview,
            } => {
                if url.is_empty() {
                    self.push_endpoints.remove(device);
                } else {
                    self.push_endpoints.insert(
                        *device,
                        PushEndpoint {
                            url: url.clone(),
                            key: key.clone(),
                            auth: auth.clone(),
                            preview: *preview,
                        },
                    );
                }
            }
            Content::DeviceInfo {
                device,
                app,
                host,
                os,
                accounts,
            } => {
                self.device_infos.insert(
                    *device,
                    DeviceInfo {
                        app: app.clone(),
                        host: host.clone(),
                        os: os.clone(),
                        accounts: accounts.clone(),
                    },
                );
            }
            Content::ChatJoined { intent, chat } => {
                self.chats_joined.insert(*intent, *chat);
            }
            Content::Received { .. }
            | Content::Send { .. }
            | Content::Sent { .. }
            | Content::Delivered { .. }
            | Content::Notice { .. }
            | Content::File { .. }
            | Content::FileEnded { .. }
            | Content::FileAnswered { .. }
            | Content::Call { .. }
            | Content::CallEnded { .. }
            | Content::ReceivedPrivately { .. }
            | Content::SendPrivately { .. }
            | Content::PeerJoined { .. }
            | Content::PeerLeft { .. }
            | Content::PeerRenamed { .. }
            | Content::TopicSet { .. }
            | Content::TitleSet { .. }
            | Content::Moderated { .. }
            | Content::Refused { .. }
            | Content::NewChat { .. }
            | Content::JoinChat { .. }
            | Content::InviteToChat { .. }
            | Content::Unknown { .. } => {}
        }
    }
}
