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
#![deny(unsafe_code)]

#[cfg(target_os = "android")]
mod android;
pub mod app;
pub mod avatar;
pub mod identicon;
#[cfg(target_os = "ios")]
mod ios;
pub mod screens;
pub mod sound;
pub mod theme;
pub mod ui;
pub mod video;
mod widgets;
