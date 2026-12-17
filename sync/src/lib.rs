//! Multi-device Tox account synchronization protocol.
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

pub mod account;
pub mod event;
pub mod fact;
pub mod frame;
pub mod migrate;
pub mod pairing;
pub mod preview;
pub mod protocol;
pub mod replica;
pub mod session;
pub mod setting;
pub mod store;
pub mod wake;
