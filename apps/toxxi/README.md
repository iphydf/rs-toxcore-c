# Toxxi

A Terminal Tox Client (TUI).

## Features

The toxcore features and how to use them in toxxi. "Todo" marks the ones toxxi
can't do yet. `/help` lists all commands with their arguments.

| Area        | Feature                                                | How                                                                                       |
| ----------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| Profile     | Name                                                   | `/nick [name]`                                                                            |
|             | Status message                                         | `/status [message]`                                                                       |
|             | Away and busy                                          | `/status_type <online\|away\|busy>`                                                       |
|             | Tox ID as a QR code                                    | `/qr`                                                                                     |
|             | New nospam                                             | `/nospam new`                                                                             |
|             | Avatar                                                 | Todo                                                                                      |
|             | Profile encryption                                     | Todo                                                                                      |
|             | Export the secret key                                  | Todo                                                                                      |
| Friends     | Add and remove                                         | `/friend add <tox id> [message]`, `/friend remove <friend>`                               |
|             | List and info                                          | `/friends`, `/whois [friend]`                                                             |
|             | Requests                                               | `/pending`, `/accept [index]`, `/reject [index]`                                          |
| Messages    | Chat with a friend                                     | `/query <friend>`, `/msg <friend> <text>`                                                 |
|             | Actions                                                | `/me <action>`                                                                            |
|             | Typing and read receipts                               | Shown in the chat                                                                         |
| Files       | Send and receive                                       | `/file send [friend] <path>`, `/file accept <friend> <file id>`                           |
|             | Pause, resume and cancel                               | `/file pause`, `/file resume`, `/file cancel`, `/file list`                               |
| Calls       | Audio and video                                        | Todo                                                                                      |
| Groups      | Create and join                                        | `/group create [name]`, `/group join <chat id> [name] [password]`                         |
|             | Invite and accept invites                              | `/group invite <friend>`, `/accept [index] [password]`                                    |
|             | Topic                                                  | `/topic <topic>`                                                                          |
|             | Private messages                                       | `/whisper <peer> <text>`                                                                  |
|             | Ignore peers                                           | `/ignore <peer>`, `/unignore <peer>`                                                      |
|             | Peer roles                                             | Shown in the peer list                                                                    |
|             | Leave                                                  | `/close`                                                                                  |
|             | Kick peers and set roles                               | Todo, the worker in `client/` can do it                                                   |
|             | Privacy, peer limit, password, topic lock, voice state | Todo, the worker can set them                                                             |
|             | Disconnect without leaving                             | Todo                                                                                      |
|             | Peer connection type                                   | Todo                                                                                      |
|             | Custom packets                                         | Todo                                                                                      |
| Conferences | Create, join and invite                                | `/conference create`, `/conference join <friend> <cookie>`, `/conference invite <friend>` |
|             | Topic and leave                                        | `/topic <topic>`, `/close`                                                                |
|             | Offline peers                                          | Todo                                                                                      |
|             | Audio                                                  | Todo                                                                                      |
| Devices     | Link to an account                                     | `/link <link>`, see below                                                                 |
|             | Manage devices                                         | `/device pair\|allow\|remove\|list\|map\|name`                                            |
| Network     | IPv6 and UDP                                           | `/set ipv6_enabled false`, `/set udp_enabled false`                                       |
|             | Bootstrap nodes                                        | Fetched from nodes.tox.chat                                                               |
|             | Proxy                                                  | Todo                                                                                      |
|             | TCP relay                                              | Todo                                                                                      |
|             | Hole punching and DHT announcements                    | Todo                                                                                      |
|             | Show our UDP and TCP ports                             | Todo                                                                                      |
|             | Lossy and lossless packets to friends                  | Todo                                                                                      |

## Running

Simply run the binary to start the interactive client:

```bash
bazel run //rs-toxcore-c/apps/toxxi
```

## Linking to another toxxi

You can link a toxxi instance as a device to a home toxxi instance (see
[account sync](../doc/account-sync.md)):

1.  On the home, `/device pair` gives a link, valid for 10 minutes.
2.  On the new device, run `/link <link>` using an empty profile (no friends,
    groups, or conferences).

A linked toxxi uses a separate Tox key as the device key, with only the home as
a friend. Everything shown comes from synced account events and facts
(friends, chat history, requests, invites). User actions (messages, name and
status changes, friends, creating/joining/leaving chats, answering invites) are
forwarded to the home to execute on Tox. Files, avatars, and calls still run on
the home only. The original profile event log is archived as
`events-<device key>.log`.

## Development

Toxxi uses a Registry-Based Architecture. To add a new command, add a new
`CommandDef` to the `COMMANDS` array of the matching module in `src/commands/`.
It will automatically appear in `/help`.

## Testing

### UI Snapshot Tests

Toxxi uses "golden" snapshot tests to verify the UI and widget rendering. These
tests compare the rendered terminal output against stored reference files in
`tests/snapshots/`.

To run all UI and widget tests:

```bash
bazel test //rs-toxcore-c/apps/toxxi:...
```

To update widget snapshots (e.g., after changing a single widget's rendering):

```bash
INSTA_UPDATE=always bazel run //rs-toxcore-c/apps/toxxi:widgets-sidebar-test -- --nocapture
```

To update full UI snapshots (e.g., after changing the global layout or status
bar):

```bash
INSTA_UPDATE=always bazel run //rs-toxcore-c/apps/toxxi:ui-golden-test -- --nocapture
```

To update all snapshots in the project:

```bash
# This will run all UI and widget tests and update snapshots in the source tree
for t in $(bazel query 'kind(rust_test, //rs-toxcore-c/apps/toxxi:all)' | grep -E "widgets|ui-golden"); do
    INSTA_UPDATE=always bazel run $t -- --nocapture
done
```

### Tests without Tox

Multi-device protocol behaviour (account sync, pairing, linked profiles) is
tested on `toxxi::testing::network` in a single process, where messages sent to
a friend arrive immediately as incoming events. These tests run in milliseconds
and are deterministic (see `tests/linked_test.rs`). Tests against real Tox
(`*_e2e_test.rs`) cover home-side Tox behaviour (joining groups, invites,
receipts).

### Snapshots

The snapshots are stored in `tests/snapshots/`. We use a `FakeTimeProvider`
initialized to a fixed UTC time (2023-01-01 12:00:00 UTC) to ensure
deterministic output across different environments and timezones.
