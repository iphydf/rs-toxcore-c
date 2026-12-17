//! Account devices and when they were online.

use chrono::DateTime;
use toxcore::tox::Connection;
use toxcore::types::PublicKey;

use super::account::DeviceInfo;
use super::event::HeldAccount;
use super::fact::{Connection as FactConnection, Subject};
use crate::model::Model;
use crate::utils::short_key;
use crate::view::View;

/// When a device was online.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Online {
    Now,
    /// When it was last online, in ms since the epoch.
    Last(u64),
    Unknown,
}

/// One device of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub key: PublicKey,
    /// Name as a friend of the home.
    pub name: String,
    /// Self-description, if the device wrote one.
    pub info: Option<DeviceInfo>,
    /// The home, which runs the account on Tox.
    pub home: bool,
    /// The device that shows this list.
    pub this: bool,
    pub online: Online,
}

/// Returns the account devices: home first, this device second, others by name.
pub fn list<V: View>(model: &Model<V>) -> Vec<Device> {
    let this = model.author();
    let home = model
        .config
        .home
        .unwrap_or_else(|| model.domain.self_public_key());
    let device = |key: PublicKey, name: String| Device {
        key,
        name,
        info: model.account.device_infos.get(&key).cloned(),
        home: key == home,
        this: key == this,
        online: online(model, key, home, this),
    };
    // An older version may have left a device without a name.
    let name = |key: &PublicKey| {
        model
            .account
            .devices
            .get(key)
            .filter(|name| !name.is_empty())
            .cloned()
    };
    let mut devices = vec![device(
        home,
        name(&home).unwrap_or_else(|| model.domain.self_name.clone()),
    )];
    devices.extend(
        model
            .account
            .devices
            .keys()
            .filter(|key| **key != home)
            .map(|key| device(*key, name(key).unwrap_or_else(|| short_key(key)))),
    );
    devices.sort_by(|a, b| (!a.home, !a.this, &a.name).cmp(&(!b.home, !b.this, &b.name)));
    devices
}

fn online<V: View>(model: &Model<V>, key: PublicKey, home: PublicKey, this: PublicKey) -> Online {
    if key == this {
        return Online::Now;
    }
    // Devices are friends of the home.
    if model.config.home.is_none() {
        return model
            .domain
            .friends
            .get(&key)
            .map_or(Online::Unknown, |info| {
                if info.connection != Connection::None {
                    Online::Now
                } else {
                    info.last_online.map_or(Online::Unknown, Online::Last)
                }
            });
    }
    if key == home {
        return if model.session.home_online {
            Online::Now
        } else {
            Online::Unknown
        };
    }
    // On a linked profile, the facts come from the home.
    let Some(facts) = model.session.replica.as_ref().map(|replica| replica.live()) else {
        return Online::Unknown;
    };
    let subject = Subject::Friend(key);
    if facts
        .connection(&subject)
        .is_some_and(|connection| *connection != FactConnection::None)
    {
        return Online::Now;
    }
    facts
        .last_online(&subject)
        .map_or(Online::Unknown, Online::Last)
}

impl Device {
    /// Returns a description like "rTox on Pixel 9, Android 16", or the device
    /// name while the app is unknown.
    pub fn what(&self) -> String {
        let Some(info) = self.info.as_ref().filter(|info| !info.app.is_empty()) else {
            return self.name.clone();
        };
        let mut what = info.app.clone();
        if !info.host.is_empty() {
            what = format!("{what} on {}", info.host);
        }
        if !info.os.is_empty() {
            what = format!("{what}, {}", info.os);
        }
        what
    }
}

/// An app on a phone or computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub app: String,
    pub host: String,
    pub os: String,
    pub accounts: Vec<Held>,
}

/// An account that a client holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub account: PublicKey,
    pub name: String,
    /// The client is the home of the account.
    pub home: bool,
    /// The app and host that run the home, if we know them.
    pub home_runs: Option<(String, String)>,
}

/// Returns the clients of the account, sorted by host and app. Devices that
/// haven't described themselves are left out.
pub fn map<V: View>(model: &Model<V>) -> Vec<Client> {
    let infos: Vec<&DeviceInfo> = list(model)
        .iter()
        .filter_map(|device| model.account.device_infos.get(&device.key))
        .collect();
    let home_of = |account: &PublicKey| {
        infos.iter().find_map(|info| {
            info.accounts
                .iter()
                .any(|held| held.home && held.account == *account)
                .then(|| (info.app.clone(), info.host.clone()))
        })
    };
    let held = |held: &HeldAccount| Held {
        account: held.account,
        name: held.name.clone(),
        home: held.home,
        home_runs: if held.home {
            None
        } else {
            home_of(&held.account)
        },
    };
    let mut clients: Vec<Client> = infos
        .iter()
        .map(|info| Client {
            app: info.app.clone(),
            host: info.host.clone(),
            os: info.os.clone(),
            accounts: info.accounts.iter().map(held).collect(),
        })
        .collect();
    clients.sort_by(|a, b| (&a.host, &a.app).cmp(&(&b.host, &b.app)));
    clients
}

/// Returns when a device was online, like "last online 2026-12-18 21:04", in
/// the time zone of `model`.
pub fn when<V: View>(model: &Model<V>, online: Online) -> String {
    match online {
        Online::Now => "online".to_owned(),
        Online::Last(time) => i64::try_from(time)
            .ok()
            .and_then(DateTime::from_timestamp_millis)
            .map_or_else(
                || "offline".to_owned(),
                |time| {
                    let offset = *model.time_provider.now_local().offset();
                    format!(
                        "last online {}",
                        time.with_timezone(&offset).format("%Y-%m-%d %H:%M")
                    )
                },
            ),
        Online::Unknown => "offline".to_owned(),
    }
}
