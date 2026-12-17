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

pub mod bootstrap;
pub mod call_bridge;
pub mod config;
pub mod disk;
pub mod io;
pub mod model;
pub mod msg;
pub mod quote;
pub mod runtime;
pub mod sync;
pub mod text;
pub mod time;
pub mod update;
pub mod utils;
pub mod view;
pub mod worker;
