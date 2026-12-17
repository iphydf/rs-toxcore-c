# Account sync

The `tox_sync` crate (`rs-toxcore-c/sync`) and `lib/sync` in bTox implement
this protocol.

An account has several devices. Each keeps a replica of the account's state;
replicas converge by exchanging events over Tox. Devices record what they know
or want, offline if need be, and the home device makes the Tox network match.

Not yet: independent devices with separate Tox IDs syncing friends and history,
peer-to-peer sync without a home, friends seeing multiple devices as one
person, shared message IDs, edits, reactions, extra encryption beyond Tox,
mutually distrusting devices, and merging group histories across multiple
members (groups sync as seen by the home).

## Roles

-   **Home device**: the single device running the Tox identity for the account
    (two instances using the same key fight over the DHT), such as toxxi on a
    server or bTox for local profiles. The home turns Tox traffic into events
    and carries out intents recorded by other devices. It is also a replica.
-   **Replica**: any other device. It uses a separate *device key* with only
    the home as a friend. bTox shows the account as a separate profile backed
    by that key; toxxi links with `/link`.
-   **Devices**: the device keys allowed to sync, managed on the home (in
    toxxi, `/device allow <friend>`, `/device remove <device>`) or from any
    device, and recorded in the account graph as `Device` and `DeviceGone` so
    every device knows which home friends are linked devices. The home is
    always included. Every friend receives `Hello`, but sync is only offered to
    linked devices; sync messages from other keys are ignored and create no
    state. The home records each device's Tox name with `Device` (and updates
    it on rename). The name should identify both device and client, like
    `Pixel 7 (toxxi)`, because a user may link several.
-   **Device info**: each device, the home included, describes itself with
    `DeviceInfo`: the client, the host, the operating system and the accounts
    the client holds. A device writes one after catching up with the home, and
    again on any change.
    Devices are friends of the home. Their `Connection` and `LastOnline` facts
    show when they were online. Clients can show where each copy of the account
    runs, and through the accounts each client holds, where the other accounts
    are.

### Pairing

1.  The home hands out `tox:<home address>?pair=<code>` as text and QR. The
    code is 16 random bytes in hex, single use, valid 10 minutes.
2.  The new device creates its device key and sends the home a friend request
    with message `pair:<code>`.
3.  The home accepts a request with a valid code, makes the key a device and
    records it with `Device`. Other requests are ordinary friend requests.

A replica starts with no events. Because a group or conference graph is shared
by all members, old events written by a device as an independent account in a
shared chat would become parents of new events, so the home drops those events
and all descendants. Any key previously used as a standalone account (like a
toxxi linked with `/link`) must leave prior chats and archive old events.

## Data model

### Events

All state derives from immutable events, msgpack arrays:

```
Event = [
  version: uint,          -- 3
  graph:   bin(32),       -- which graph it belongs to
  author:  bin(32),       -- device key of the device that wrote it
  parents: [bin(32)],     -- every head of the graph when it was written
  rank:    uint,          -- 1 + max(rank of parents), 0 for no parents
  time:    int,           -- author's clock, ms since the Unix epoch
  content: Content,
]
```

-   The event ID is SHA-256 of the exact encoded bytes, which devices store and
    forward unchanged.
-   Listing all heads as parents merges concurrent branches on the next write.
-   `time` is for display only. It must be within 8.64 × 10¹⁵ ms of the epoch
    (the ECMAScript/Dart date range), or the event doesn't decode.

### Graphs

Graph IDs are deterministic. Any device can write the first event of a graph:

| Graph | ID | Holds |
|---|---|---|
| Account | `SHA-256("account" ‖ account_pk)` | Desired state and friend details |
| Friend chat | `SHA-256("friend" ‖ account_pk ‖ friend_pk)` | Messages and receipts |
| Group | `SHA-256("group" ‖ chat_id)` | Messages |
| Conference | `SHA-256("conference" ‖ conference_id)` | Messages |

The account graph is always synced in full. Conversation graphs can be synced
partially, with older history paged on demand.

### Content

`Content` is `[tag: uint, ...fields]`. Unknown tags are stored and forwarded
untouched and contribute nothing to state.

Tag numbering: within each msgpack integer size, the lower half is for
conversation kinds and the upper half for account kinds, each numbered from the
start of its half without gaps. One byte: conversation from 0, account from 64.
When a half is full, it continues in the next size (two bytes: conversation
from 128, account from 192). `tox-proto` reads one-byte tags today, so tags
past 255 need it widened first.

Account graph:

| Tag | Content | Merge rule |
|---|---|---|
| 64 | `WantFriend[pk: bin, request_message: str?, nospam: uint?]` | Per friend, last writer wins against `UnwantFriend`; any device, but never for the account's devices |
| 65 | `UnwantFriend[pk: bin]` | " |
| 66 | `ReadUpTo[graph: bin, event: bin, rank: uint]` | Per graph, highest rank wins; reads every event of that rank or lower |
| 67 | `FriendRequest[pk: bin, message: str]` | Pending until a later `WantFriend` or `UnwantFriend` for `pk`; home |
| 68 | `MergeChat[chat: ChatId, bot: bin, into: ChatId, into_bot: bin, merged: bool]` | Per `chat`, last writer wins; `chat` shows with `into`, whose bot `into_bot` relays its messages as `bot` does in `chat`; `merged: false` shows them apart; any device |
| 69 | `RelayBot[chat: ChatId, bot: bin, relays: bool]` | Per `chat`, last writer wins; `bot` relays another chat's messages in `chat`; `relays: false` stops; any device |
| 70 | `Fact[subject: Subject, value: Value]` | Per subject and value kind, last writer wins; home (see Facts and wishes) |
| 71 | `Want[subject: Subject, value: Value]` | What a device asks Tox to say; per subject and value kind, the last `Fact` or `Want` wins; any device |
| 72 | `ChatInvite[from: bin, kind: uint, name: str, invite: bin]` | Pending until answered; friend `from` invites the account to a chat of `kind` (as in `ChatId`) named `name` (empty for a conference); `invite` is what Tox joins with; home |
| 73 | `AnswerInvite[invite: bin, join: bool, password: str?]` | Per invite, last writer wins; `invite` is the `ChatInvite` event; `join` asks the home to join, with `password` for a group that has one; `false` declines; any device |
| 74 | `InviteJoined[invite: bin, chat: ChatId?, needs_password: bool]` | Per invite, last writer wins; the chat the home joined, or none where Tox refused; `needs_password` for a missing or wrong password; home |
| 75 | `Setting[scope: Scope, setting: Setting]` | Per scope and setting kind, last writer wins; any device (see Settings) |
| 76 | `ClearSetting[scope: Scope, kind: uint]` | Removes the setting of `kind` for `scope`, same rule; any device |
| 77 | `Device[pk: bin, name: str]` | Per `pk`, last writer wins against `DeviceGone`; `pk` is one of the account's devices, named `name`; any device |
| 78 | `DeviceGone[pk: bin]` | Same rule; `pk` is no longer one of the account's devices; any device, but never for the home |
| 79 | `NewChat[kind: uint, name: str, privacy: uint]` | The home founds a group (`kind` 0, `privacy` as in `Privacy`) or a conference (`kind` 1) named `name`; any device |
| 80 | `JoinChat[chat_id: bin, password: str?]` | The home joins a public group by its chat ID; any device |
| 81 | `InviteToChat[chat: ChatId, friend: bin]` | The home invites a friend to a chat; any device |
| 82 | `ChatJoined[intent: bin, chat: ChatId?]` | Per intent, last writer wins; what the home made of `NewChat` or `JoinChat` event `intent`: the chat, or none where Tox refused; home |
| 83 | `PushEndpoint[device: bin, url: str, key: bin, auth: bin, preview: bool]` | Per `device`, last writer wins, until a `DeviceGone` for it; where the home wakes `device` (see Waking devices), nowhere if `url` is empty; `preview` asks for a `Preview` in each push; only `device` itself |
| 84 | `DeviceInfo[device: bin, app: str, host: str, os: str, accounts: [HeldAccount]]` | Per `device`, last writer wins, until a `DeviceGone` for it; `device` runs the client `app` on `host` (a phone's device name or a computer's host name) with `os`, and the client holds `accounts`, this one too; only `device` itself |

`ChatId` is `[kind: uint, id: bin]`: 0 group, 1 conference.

`HeldAccount` is `[account: bin, name: str, home: bool]`: the key of the home,
the name of the account, and whether the client is the home.

-   The home writes `WantFriend` and `UnwantFriend` to record the current friend
    list. Devices write these events to add, accept, or remove friends.
-   A device writes `ReadUpTo` after displaying a conversation to the end.
-   **Merged chats** (`MergeChat`): two chats bridged by a bot that relays each
    message as `<name> message`. A client merging them displays a single chat.
    Relayed messages appear under `name`. When both a message and the relayed
    copy arrive, only the first one is shown, counted as unread, and triggers a
    notification. Outgoing messages go to `into`. Clients that do not merge
    show both chats.
-   **Relay bots** (`RelayBot`): the same display for one such chat alone. A
    merged chat uses its `MergeChat` instead.

#### Settings

Settings belong to the account and stay the same across all devices. They are
defined here so every client can understand them. Client-local settings stay
on the client.

```
Scope = Account                  -- tag 0
      | Conversation(graph: bin) -- tag 1
```

`Setting` is `[kind, [fields]]`, fields always in an array:

| Kind | Setting | Scope | Fields |
|---|---|---|---|
| 0 | `Mute` | Conversation | `until: uint?, mentions: bool`; no notifications until `until` (ms since the epoch; none = forever), except for messages naming the account where `mentions`; unread still counts |
| 1 | `PictureFormat` | Conversation | `format: uint`; camera/gallery pictures sent as they are (0) or as lossless QOI (1); unknown formats send as they are |

-   Per kind and scope, higher rank wins, then higher event ID; times aren't
    used. `ClearSetting` takes part the same way and restores the default.
-   A kind is one decision written whole, never merged with another of its
    kind. Independently changed things are separate kinds.
-   When updating a setting, preserve any trailing unknown fields unchanged.
    When writing a new setting from scratch, include no unknown fields.
-   Fields are only appended, each with a default meaning the old behaviour.
    Readers skip unknown fields. A change older readers would misread needs a
    new kind; readers knowing both act on the newer.
-   Unknown or undecodable settings are stored and forwarded without effect.
-   An encoded setting can be at most 1024 bytes. The home rejects larger
    settings.
-   The client decides what counts as naming the account for `Mute`.

#### Invites

-   An invite shows on every device until declined or joined.
-   Joining is in progress while the latest answer is `join` with no later
    `InviteJoined`. An `InviteJoined` with no chat means the join failed.
    Sending `join` again retries.
-   Tox consumes an invite on first use and checks the group password
    afterward. A device answering `join` should prompt for a password if the
    group requires one.
-   An `InviteJoined` without a chat after one with a chat means the chat
    turned the home away (e.g. wrong password): the invite is spent.
-   After joining, clients display the chat from facts.

Conversation graphs:

| Tag | Content | Written by |
|---|---|---|
| 0 | `Received[from: bin?, sender: str, message: bin, kind: uint]` | Home, for incoming messages |
| 1 | `Send[sender: str, message: bin, kind: uint]` | Any device: "please send this" |
| 2 | `Sent[intent: bin]` | Home, once toxcore accepted the message |
| 3 | `Delivered[intent: bin]` | Home, on the friend's read receipt |
| 4 | `Notice[text: str]` | Home: anything else worth a line, in the home's words |
| 5 | `File[sender: str, file_id: bin?, name: str, size: uint, incoming: bool, blob: bin?]` | Home, when a transfer starts; any device, as "please send blob `blob`" |
| 6 | `FileEnded[file: bin, ok: bool, blob: bin?]` | Home, when it finishes or fails; `blob` is set, and held by the home, when it ended well |
| 7 | `FileAnswered[file: bin, accepted: bool]` | Any device: accept or decline an incoming `file`, or cancel an outgoing one; the home ends a file it no longer has as failed |
| 8 | `Call[sender: str, incoming: bool, video: bool]` | Home, when a call with the friend starts ringing |
| 9 | `CallEnded[call: bin, duration: uint?, declined: bool]` | Home, when `call` ends; `duration` connected time in ms, if any; `declined` if it rang here and was declined |
| 10 | `ReceivedPrivately[from: bin, sender: str, message: bin, kind: uint]` | Home, for a message to the account alone in a group |
| 11 | `SendPrivately[to: bin, sender: str, message: bin, kind: uint]` | Any device: "please send this to `to` alone"; `Sent` and `Delivered` answer it as they answer `Send` |
| 12 | `PeerJoined[peer: bin, name: str]` | Home, when `peer` joins the chat as `name` |
| 13 | `PeerLeft[peer: bin, name: str]` | Home, when `peer`, last named `name`, leaves the chat |
| 14 | `PeerRenamed[peer: bin, old: str, name: str]` | Home, when `peer` changes their name from `old` to `name` |
| 15 | `TopicSet[by: bin?, name: str, topic: str]` | Home, when `by`, named `name`, sets a group's topic |
| 16 | `TitleSet[by: bin?, name: str, title: str]` | Home, when `by`, named `name`, changes the chat's name: a conference's title or a group's name |
| 17 | `Moderated[by: bin?, name: str, peer: bin?, peer_name: str, role: Role?]` | Home, when `by`, named `name`, gives `peer` (`peer_name`) `role` in a group, or kicks them where `role` is absent |
| 18 | `Refused[event: bin, reason: str]` | Home: the home took the event from a device but can never carry it out. The reason is in the home's words |

-   `message` contains the exact raw bytes from Tox. Only clients displaying
    the message decode them, which preserves in-message formats such as the
    TRIfA V3 trailer.
-   `kind` is the Tox message type (normal or action).
-   `from` is the sender's key in groups and conferences, absent in friend
    chats. `sender` is the name at the time of writing.
-   Clients format tags 12 to 17 locally in the user's language. A key is
    omitted when unknown to the home (in groups, our own key is the group self
    key); `name` is empty when Tox does not provide one. Names reflect the value
    at the time.

**Last writer wins** compares `(rank, id)`: higher rank wins (a causally later
write always has a higher rank), then higher event ID. No clocks.

### Display order

Sort events by rank, effective time (`max(time, effective time of parents)`),
and event ID.

### Facts and wishes

Information from Tox about the account, friends, chats, and chat members is
stored as *facts*. Each fact is a typed value attached to a subject.

```
Subject = Account                 -- tag 0
        | Friend(pk: bin)         -- tag 1
        | Chat(chat: ChatId)      -- tag 2
        | Peer[chat: ChatId, pk: bin]  -- tag 3, someone else in a chat; our key in it is the chat's SelfKey
```

`Value` is `[kind, value]`; at most one value per kind per subject:

| Kind | Value | Subjects | Kept | Wish |
|---|---|---|---|---|
| 0 | `Name(str)` | Account, Friend, Chat, Peer | Account, Friend, Chat; Peer live | Account; Chat for conferences, whose name is their title |
| 1 | `StatusMessage(str)` | Account, Friend | yes | Account |
| 2 | `Status(UserStatus)` | Account, Friend, Peer | Account; Friend and Peer live | Account |
| 3 | `Connection(Connection)` | Account, Friend | live | |
| 4 | `Typing(bool)` | Friend | live | |
| 5 | `Topic(str)` | Chat, groups only: a conference's title is its name | yes | Chat |
| 6 | `Role(Role)` | Chat (ours), Peer | Chat; Peer live | Peer |
| 7 | `Privacy(Privacy)` | Chat | yes | Chat |
| 8 | `PeerLimit(uint)` | Chat | yes | Chat |
| 9 | `Password(str)` | Chat; empty for none | yes | Chat |
| 10 | `TopicLock(bool)` | Chat | yes | Chat |
| 11 | `VoiceState(VoiceState)` | Chat | yes | Chat |
| 12 | `Joined(bool)` | Chat | yes | Chat, `false` only: leave it |
| 13 | `SelfName(str)` | Chat, where our name in it is its own | yes | Chat |
| 14 | `Present(bool)` | Peer | live | Peer, `false` only: kick them |
| 15 | `Address(bin)` | Account, its Tox address | yes | |
| 16 | `Call(CallState)` | Friend, their call with the account | live | |
| 17 | `CallRelay(bool)` | Account: the home connects devices to its calls | live | |
| 18 | `SelfKey(bin)` | Chat, groups only: our key in it, which is its own | yes | |
| 19 | `Avatar(bin?)` | Account, Friend: the blob of their avatar image, none when they have none | yes | Account |
| 20 | `LastOnline(uint)` | Friend, while not online: when they were last online, in ms since the epoch | live | |

Tox's own values: `UserStatus` 0 online, 1 away, 2 busy; `Connection` 0 none,
1 TCP, 2 UDP; `Role` 0 founder, 1 moderator, 2 user, 3 observer; `Privacy`
0 public, 1 private; `VoiceState` 0 everyone, 1 moderators, 2 founder.
`CallState` is 0 none, `[1, video: bool]` ringing at the home, 2 answered by a
device. Unknown kinds and values are kept, passed on, and show nothing.

-   *Kept* facts are `Fact` events in the account graph. The home writes them
    whenever Tox state changes so devices can read them offline.
-   *Live* facts change too often and are only true while the home is online.
    They're sent in-session (`Facts`) and never stored. Chat membership is
    live.
-   The home sends `LastOnline` when a friend goes offline and when a session
    starts with the friend offline. Devices show it only while `Connection` is
    none.
-   A *wish* (`Want[subject, value]`) requests a fact value. For the kinds
    marked in the table, the home updates Tox to match and records the
    resulting fact. A refused wish leaves the fact unchanged. Wishes are
    declarative: repeating a wish is a no-op. Offline wishes apply upon reaching
    the home unless superseded by a higher-ranked `Fact` or `Want` for the same
    subject and kind.
-   Clients derive all displayed Tox state from facts.

## Bridging to Tox

The home makes toxcore match the account state:

-   **Incoming** messages become `Received` events in the conversation graph.
-   **Outgoing**: a `Send` without a `Sent` is pending. The home sends it when
    the friend is online, split if longer than Tox takes, then writes `Sent`.
    A crash between toxcore accepting it and `Sent` hitting disk resends it on
    restart (one rare duplicate is accepted).
-   **Receipts**: read receipts become `Delivered` events. For a split message,
    the receipt of the final part produces `Delivered`.
-   **Friends**: `WantFriend` for an unknown key sends a friend request or
    accepts a pending request. `UnwantFriend` deletes the friend. An outdated
    change from a device does nothing when a newer event for the same friend
    outranks it. Incoming requests become `FriendRequest` events.
-   **Invites**: incoming invites become `ChatInvite`. A `join` answer is
    carried out with `tox_group_invite_accept` (with its password) or
    `tox_conference_join` once the inviting friend is online, and recorded as
    `InviteJoined`. A group that turns the home away afterwards is left, and
    the invite re-recorded without a chat. A later `join` on a spent invite is
    recorded at once: joined if the home is in the chat, failed otherwise.
    Answers given on the home are recorded too.
-   **Facts**: Tox reports become `Fact` events (kept kinds, on change) or
    `Facts` messages to devices in session (live kinds). A session starts with
    all live facts. The devices are Tox friends of the home, and the home sends
    their `Connection` as for any friend, so each device sees which of the
    others are online.
-   **Wishes**: carried out with the matching Tox call (`tox_self_set_name`,
    `tox_group_set_topic`, `tox_group_set_role`, `tox_group_kick_peer`, ...).
-   **Avatars**: Tox sends avatars as file transfers of kind 1
    (`TOX_FILE_KIND_AVATAR`) using the image SHA-256 (the blob ID) as the file
    ID. The home accepts an avatar transfer from a friend unless the blob is
    already stored, verifies the SHA-256 hash, and records `Avatar` for that
    friend (size 0 clears the avatar). The home sends the account avatar (or
    size 0 if unset) to friends when they come online and whenever the avatar
    changes. Before applying an `Avatar` wish, the home fetches the blob from
    the device.

## Files

The raw bytes of a file form a *blob*, identified by the SHA-256 hash (blob
ID). Events reference blobs by ID instead of embedding file data. File
transfers are only supported in friend chats.

-   **From a device**: the device stores the file and writes a `File` event
    with `incoming: false`, no `file_id`, and the `blob` ID (serving as both
    message and intent). The home fetches the blob if needed, sends the file
    when the friend is online, and writes `FileEnded`. If the device no longer
    has the blob, the transfer fails. Until the file has ended, any device can
    cancel it with `FileAnswered`. The home then stops fetching and sending it,
    and ends it as failed.
-   **From a friend**: the home writes `File` with `incoming: true`. The home
    accepts the transfer when a device sends `FileAnswered` (or immediately if
    configured on the home). Devices automatically accept files up to the
    configured auto-accept size if no answer or `FileEnded` exists yet.
-   **Through the home**: the home stores completed files and records the blob
    ID in `FileEnded`.
-   **To a device**: a device fetches the blob ID listed in `File` or
    `FileEnded`. bTox fetches files up to the auto-accept limit automatically,
    fetches accepted files immediately, and fetches larger files on demand.
    Devices also fetch blobs referenced by `Avatar` facts.

Blob transfers work in either direction within a session:

1.  Send `WantBlob[blob]` to request a blob.
2.  The other side answers with a Tox file transfer of kind 176, file ID = blob
    ID, size = blob size, or `NoBlob[blob]`.
3.  The receiver only accepts blobs requested from that friend and may seek to
    resume an interrupted transfer. After downloading, the receiver verifies
    the SHA-256 hash. A hash mismatch discards the data and behaves like
    `NoBlob`.

If a session disconnects mid-transfer, request the blob again in the next
session.

## Calls

The home takes the account's calls and relays each to a device. A ringing
friend shows as `Call(Ringing)` on every device in session. The device that
answers or places a call sends `Call[friend, Connect]`; the home answers or
places the friend's call, then calls that device with toxav and passes frames
between the two calls until either ends. The fact becomes `Answered`, so
other devices stop ringing. The home records `Call` and `CallEnded` in the
friend's chat. Re-encoding at the home costs a codec's delay and CPU.

## Waking devices

A phone that goes offline while closed can register a Web Push endpoint
(RFC 8030) from a push service such as a UnifiedPush distributor. It publishes a
`PushEndpoint` event containing the `url`, the uncompressed 65-byte P-256 public
`key`, and the 16-byte `auth` secret. Publishing an empty `url` unregisters the
endpoint.

The home wakes a device for the events a person wants to hear about:
`Received`, `ReceivedPrivately`, `File` and `Call` with `incoming`,
`FriendRequest` and `ChatInvite`. For each device with an endpoint, it keeps a
list of these events, without those from muted chats. An event stays on the list
until one of these things happens:

-   The device confirms the event (see the session below).
-   The chat is read up to this event (`ReadUpTo`). Requests and invites need an
    answer instead.
-   The user answers or declines it. If nobody answers a call, we replace it by
    the `CallEnded` event and push that as a missed call.
-   The chat is muted or removed.
-   The push service accepts a push with the event.
-   A day passes.

An event is due at once, or after 10 seconds if the device is in a session. Tox
can take half a minute to notice that a device stopped or lost the network. The
event also waits for 10 seconds if the user was active in the home or on another
device during the last 5 minutes. When a device starts a session, all events on
its list wait for 10 seconds.

When an event is due, we send one push with all waiting events of that chat.
Invites belong to the chat with the friend who sent them.

-   There is one push per device at a time, and a pause of 5 seconds after it.
    Push services may drop a push if the next one comes too soon.
-   After a push, the chat waits for 10 seconds, then 20, 40 and so on. The
    longest wait is 1 minute for friends, and 15 minutes for groups and friend
    requests. We start again at 10 seconds when the user reads the chat, or when
    the device confirms something in it.
-   Calls go first. They only wait for earlier calls in the same chat.
-   If there is no answer within 30 seconds, the push has failed. We then wait
    for 1 minute before the next push to this device. With more failures, this
    grows to 2, 4, 8 and 15 minutes. If the answer has a `Retry-After`, we use
    that instead, but never more than a day.
-   404 and 410 mean that the endpoint is gone. We don't use it again until the
    device starts a session or records an endpoint.
-   The request has `TTL: 86400` and `Urgency: high`.
-   We encrypt the payload with RFC 8291 (`aes128gcm`, single record). It's
    empty unless the device asks for a `Preview`. If the operating system allows
    it, devices drop pushes that they can't decrypt.

We only keep the list in memory. If the home restarts, it forgets about waiting
events. Devices get them in the next session.

When woken, the device stays online until it has caught up with the home (see
the session below) and shows new events as usual. Late confirmation can wake a
device that holds the events already. It then finds
nothing new.

### Previews

Some phones don't start the app for a push. For those, the push itself can
contain the new messages:

```
Preview = [account: bin, graph: bin, event: bin, chat: str, lines: [Line],
           unread: uint]
Line    = [kind: uint, sender: str, text: str, time: int, video: bool]
```

-   `graph` is the chat, or the account graph for a `FriendRequest`. We also
    need the `account`, because all accounts in a group have the same graph.
-   `event` is the newest event in the push.
-   `chat` is the name of the friend or group. It's empty for a `FriendRequest`.
-   `lines` has the events from oldest to newest. `kind` is the tag of the
    content. A missed call has the tag of `CallEnded`, but the `time` and
    `video` of the call.
-   `text` is the message without its quotes, or the name of a file or group.
    It's empty for calls. An action has the text `* <name> <message>`.
-   `sender` is empty for friends and for actions.
-   `unread` is the number of unread messages in the account, without those in
    muted chats.

The record to encrypt always has 2048 bytes: the preview, the delimiter (2) and
zeros. This hides the length of the messages. We cut names to 128 bytes. If the
preview is still too long, we leave out the oldest lines. If the newest line is
too long by itself, we cut its text. We never split a character.

## Transport

### Packets

All sync traffic uses Tox custom lossless packet `0xb0` (176). Because
lossless packets are already reliable and ordered per friend, this protocol
needs no sequence numbers, acknowledgements, or retransmissions.

```
[packet id: u8] [flags: u8] [payload: up to 1371 bytes]
```

`flags` bit 0 = final frame, bit 1 = first frame. A message is the payloads
from a first frame through a final frame. A first frame discards anything
before it (a connection that ended mid-message). One message at a time per
connection, so no reassembly IDs.

Example: `Hello[version: 1, features: 1]` is `b0 03 92 00 92 01 01`. Both
implementations test against these bytes.

### Back-pressure

Each connection has a frame FIFO. On `SENDQ` from
`tox_friend_send_lossless_packet`, sending pauses until the next
`tox_iterate`. On disconnect the queue is dropped and the session restarts on
reconnect.

### Limits

Enforce these limits before decoding. Drop any oversized message along with
all remaining frames.

| Limit | Value |
|---|---|
| Message | 1 MiB |
| Event | 64 KiB |
| Avatar | 64 KiB |
| Events per `Events` | Whatever fits in one message |

Respond to at most the first 64 hashes in a `Want` message.

## Sync protocol

Each session message is `[tag: uint, ...fields]`, one framed message.

| Tag | Message | Meaning |
|---|---|---|
| 0 | `Hello[version: uint, features: uint]` | First message from both sides |
| 1 | `Summary[[graph: bin, digest: bin]]` | Per graph, SHA-256 of its sorted heads |
| 2 | `Heads[graph: bin, heads: [bin]]` | The sender's heads of one graph |
| 3 | `Want[hashes: [bin]]` | Send me these events |
| 4 | `Events[events: [bin]]` | Encoded events, as stored |
| 5 | `History[graph: bin, before: [bin], limit: uint]` | Send up to `limit` ancestors of `before`, newest first |
| 6 | `WantBlob[blob: bin]` | Send me this blob as a file transfer |
| 7 | `NoBlob[blob: bin]` | I don't hold this blob |
| 8 | `Facts[facts: [[Subject, Value]], all: bool]` | Live facts, never stored; `all` replaces all sent before; `Present(false)` drops a subject's live facts |
| 9 | `Call[friend: bin, action: CallAction]` | From a device: `[0, video: bool]` connects it to the friend's call, answering or placing it; 1 hangs up or declines |

Session:

1.  Both sides send `Hello` when the friend comes online, before anything
    else, and again if offered features change. Either `Hello` may arrive
    first. The home replies to a repeated `Hello` from a device with another
    `Hello` (in case the device restarted before Tox noticed); devices do not
    reply to `Hello`. `features` is a bitmask where bit 0 is account sync and
    unknown bits are preserved and ignored.
2.  Both sides send `Summary` listing all local graphs. The home also sends
    `Facts` with `all` set to true.
3.  When receiving a `Summary`, reply with `Heads` for each local graph with a
    different or missing digest. Graphs present only on the remote side arrive
    when the remote side replies to the local `Summary`.
4.  Send `Want` for missing heads and then for missing parents of received
    events. Continue until the account graph is complete and each conversation
    graph reaches the desired history depth.
5.  New events are then pushed as `Events` when written. An unknown parent
    triggers a `Want`.
6.  Devices confirm each `Events` message. After storing the events, a device
    sends `Heads` for each graph in the message, along with the other replies.
    The home takes an event as confirmed when the device's `Heads` for that
    graph has the event or an event that builds on it. The same digest in the
    `Summary` of a device confirms all events in the graph. A device that stops
    before storing the events never confirms them.

A device has caught up once it holds everything the home had at the start of
the session. The device then has the `Summary` from the home, and `Heads` from
the home for each graph where the two summaries differ. It holds every head
named in those `Heads` and waits for no answer.

A replica may keep conversation graphs partial (storing only heads and recent
events) and fetch older messages with `History` on scroll-back. Replicas use
`History` instead of sending a separate `Want` per parent to fill gaps until
the account graph is complete and each conversation connects to existing local
events.

Requests are answered in the order they came. A replica asks one thing at a
time about a graph. After a `History` or a `Want`, the replica sends a `Want`
for the newest event that the request was about. The replica holds that
event. The answer to that ends the answers before it, and only then does the
replica ask more about the graph.

In a session a replica asks for the ancestors of an event once, and for an
event by ID once. A `History` starts from events with none of their parents.
The missing parents of other events are asked for by ID, and so are parents
that a `History` didn't bring.

A home takes a device's event that the device may write but the home can never
carry out, and writes a `Refused` for it in the same graph. Later events from
the device build on the refused event normally, so no subsequent events are
lost. A device shows
the event as failed, with the reason. An event the home can't carry out yet
waits until it can, also over a restart. A message or file to a chat waits
until the home is in the chat, even one that Tox lost, as after a kick.
Events a device may not write at all are still dropped.

At the start of a session, the replica asks about every graph with a gap.
After a restart in the middle of a catch-up it may hold all heads already.
Then nothing in the session would make it ask.

## Storage

-   **toxxi**: `events.log`, append-only records
    `[length: u32 big-endian][event]`. A record cut short by a crash is dropped
    on start. Events are flushed to disk before being sent to devices, so a
    crash cannot leave a device holding a home event that the home lost. The
    home only accepts events authored by the sending device. Conversations are
    rebuilt from the log at startup.
    `state.json` keeps everything else but messages: the profile, friends,
    conversations (peers, topic, ignored peers), pending requests and invites,
    file transfers, console, Tox logs, windows, input history and log filters.
    Snapshots are deferred. Blobs, avatars included, are in `blobs/`,
    named by hex ID; received files are also in the downloads directory.
-   **bTox**: a linked account is a profile with a `home` device. Events are
    stored in `sync_events` (`profile`, `id`, `graph`, `rank`, `bytes`). Live
    facts are stored in `live_facts`, which local Tox profiles populate in the
    same way.
    Chats and messages are derived from them when shown, not copied into
    bTox's own contacts and messages. Backups leave them out. Blobs are
    attachments, except avatars, which are in `avatars`; sent and fetched
    files are in `transfers`.

## Encoding

msgpack as written by `tox-proto` (`tox-proto/encoding.md`). Rust derives the
codec, while the Dart codec in bTox follows the same rules by hand:

-   Structures and tuples are arrays in field order.
-   An enum value is `[tag, [fields]]`, `[tag, field]` for a single field, or
    the bare tag for none. Tags are those in the tables above.
-   An optional is `[]` when absent, `[value]` when present.
-   Byte strings are `bin`, text is `str`.
-   An event is `[version, event]`, read exactly: trailing bytes are an error.
-   New fields are always appended with `#[tox(default)]`. Readers supply
    defaults when new fields are absent and skip unknown trailing fields. A
    single-field variant cannot gain fields, so adding a field requires a new
    tag. Unknown tags are preserved verbatim.
-   `#[tox(lenient)]` enums (such as `Setting`) wrap each variant payload in an
    array. If decoding the payload fails, the reader falls back to the unknown
    variant and preserves the original bytes.
-   Skipping a value runs iteratively without recursion and never allocates
    memory based on untrusted length prefixes.

The cases in `sync/conformance` are checked against both implementations.

## Security

-   Only allowlisted device keys are offered sync. Sync messages from any
    friend are decoded (bounded, non-recursive); from keys not allowed, only
    `Hello` is acted on.
-   Sync only updates the device list via `Device` and `DeviceGone` events from
    a linked device (never removing the home).
-   The home accepts only events authored by that device for device-writable
    kinds: in account conversations, `Send`, `SendPrivately`, `FileAnswered`,
    and `File` (with a blob to send), plus `Send`, `SendPrivately`, and `File`
    in past chats; in the account graph, `ReadUpTo`, `MergeChat`, `RelayBot`,
    `Setting` and `ClearSetting` (for the account or conversations),
    `WantFriend` and `UnwantFriend` (excluding linked device keys),
    `AnswerInvite` (for a pending invite), `Want` (for allowed wishes),
    `Device`, `DeviceGone`, `NewChat`, `JoinChat`, `InviteToChat` (for
    current chats), and `PushEndpoint` (for the device itself). The home
    records everything else itself.
-   The home accepts an event from a device only after all parent events are
    present, processing lower ranks first. Events without parents are only
    valid at rank 0. Account events referencing a deleted chat are stored
    without effect so the graph has no gaps.
-   Removing a device terminates the active session and rejects future
    connections. No key rotation is needed because Tox encrypts traffic per
    friend. Only devices with `preview` need a new push key, because the removed
    device can encrypt any text for the old one.
-   Events aren't signed; replicas trust events relayed through the home.
-   Check all size limits before decoding or storing data.
-   Accept a blob transfer only from the requested friend and only if the blob
    ID matches the request.
-   Because any friend can send an avatar, clients must enforce a pixel limit
    when decoding avatar images.
-   A push without `preview` carries no event, so no event leaves Tox, now or
    after a device key is stolen. With `preview`, names and messages leave Tox
    in encrypted form. The push service can't read them, but someone who stores
    the pushes and steals the push key later can. To limit this, a device should
    make a new key on every day that it's used, and delete the old one a day
    later.
-   The push service sees when the home wakes a device, how often, and the
    addresses of both. A device that wants none of this registers no endpoint
    and stays online or syncs only while open.
-   Someone who knows the URL of an endpoint can send pushes to it. This is not
    enough to wake a device that can drop them. Other phones show a notification
    without any text from the push.
-   Nothing is encrypted at rest. Group passwords (kept facts, invite answers)
    are in plaintext in the account graph on every device and in `events.log`.

