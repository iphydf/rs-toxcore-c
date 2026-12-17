# rTox

A Tox client with a graphical interface for Android, iOS and the desktop. It shares
the client in `client/` with toxxi and draws its screens with
[Blinc](https://github.com/project-blinc/Blinc).

## Features

-   Messages and files in chats with friends, groups and conferences.
-   Friend requests and invites, the profile with an avatar, and settings.
-   Linking to an account and managing its devices.
-   Audio and video calls, also through the home on a linked profile.
-   On Android: notifications for messages and calls, which also work while
    rTox is in the background.

## Running

From the monorepo root:

```bash
bazel run //rs-toxcore-c/apps/rtox
```

Outside the monorepo, we build rTox with Cargo in a Nix shell, which has the
libraries and a c-toxcore with the API of the bindings. From `rs-toxcore-c`:

```bash
nix-shell apps/rtox/shell.nix --arg c-toxcore ../c-toxcore --run 'cargo run -p rtox'
```

`--arg c-toxcore` takes any c-toxcore checkout. Without it, the shell fetches a
fixed version. Without Nix, rTox needs c-toxcore installed and the headers of
ALSA, as in CI.

The tests run with `bazel test //rs-toxcore-c/apps/rtox/...` or
`cargo test -p rtox`. The render test draws every screen
into PNG files and needs Vulkan: `cargo test -p rtox -- --include-ignored` runs
it, and `RTOX_SHOTS` names the directory for the pictures.

## Android

`android/` builds the APK with the Android tools from c-toxcore's
`other/android`:

```bash
cd apps/rtox/android
nix-shell --arg c-toxcore ../../../../c-toxcore --run ./build.sh
```

The APK is in `app/build/outputs/apk/debug`. `build.sh x86_64` builds only for
the emulator. rTox needs Android 9 or newer, for echo cancellation in calls.

## iOS

`ios/build.sh` builds the app for the iOS simulator and for iPhones, on a Mac
with Xcode and rustup. Give it the directory that has a `Tox.xcframework` and
the toxcore headers in `include/tox`:

```bash
apps/rtox/ios/build.sh path/to/toxcore            # both
apps/rtox/ios/build.sh path/to/toxcore device     # only for iPhones
```

The apps are in `ios/build/simulator/rTox.app` and `ios/build/device/rTox.ipa`.
Sign the IPA before you install it. rTox has no file picker and no camera on
iOS yet.
