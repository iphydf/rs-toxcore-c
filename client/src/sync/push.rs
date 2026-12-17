//! Sends RFC 8030 Web Push notifications to wake offline devices. A push is
//! empty, or contains a preview if the device asked for that. We encrypt both
//! according to RFC 8291, so the device knows the push came from its home.

use std::collections::HashSet;
use std::sync::mpsc;
use std::time::Duration;

use crate::sync::account::PushEndpoint;
use crate::sync::preview::Preview;
use crate::sync::wake::{ANSWER_WITHIN, Outcome, Push};
use ring::error::Unspecified;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, agreement, hkdf};
use tokio::sync::mpsc as async_mpsc;
use tokio::task::JoinSet;

use crate::msg::{IOEvent, Msg};
use crate::utils::Tell;

/// Record size in the header. One record holds the whole message.
const RECORD_SIZE: u32 = 4096;

/// Seconds a push service keeps a message for a device that's away.
const TTL: &str = "86400";

/// A push to the device behind `endpoint`.
#[derive(Debug, Clone, PartialEq)]
pub struct Wake {
    pub endpoint: PushEndpoint,
    pub push: Push,
    pub preview: Option<Preview>,
}

/// Encrypt `preview` for `endpoint`. Without one, the message only contains the
/// delimiter of the last record (2).
pub fn body(endpoint: &PushEndpoint, preview: Option<Preview>) -> Result<Vec<u8>, Unspecified> {
    encrypt(endpoint, preview.map_or_else(|| vec![2], Preview::record))
}

/// Length of an HKDF output.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &hkdf::Prk, info: &[&[u8]], out: &mut [u8]) -> Result<(), Unspecified> {
    prk.expand(info, Len(out.len()))?.fill(out)
}

/// Derives the content encryption key and nonce from the shared ECDH secret,
/// the device's `auth` secret and public key, our public key, and the `salt`.
pub fn derive(
    ecdh_secret: &[u8],
    auth: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8],
) -> Result<([u8; 16], [u8; 12]), Unspecified> {
    let mut ikm = [0; 32];
    let prk_key = hkdf::Salt::new(hkdf::HKDF_SHA256, auth).extract(ecdh_secret);
    expand(
        &prk_key,
        &[b"WebPush: info\0", ua_public, as_public],
        &mut ikm,
    )?;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&ikm);
    let mut cek = [0; 16];
    let mut nonce = [0; 12];
    expand(&prk, &[b"Content-Encoding: aes128gcm\0"], &mut cek)?;
    expand(&prk, &[b"Content-Encoding: nonce\0"], &mut nonce)?;
    Ok((cek, nonce))
}

/// Encrypts `record` (a message with its delimiter) with AES-128-GCM.
pub fn seal(cek: &[u8; 16], nonce: [u8; 12], mut record: Vec<u8>) -> Result<Vec<u8>, Unspecified> {
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, cek)?);
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut record,
    )?;
    Ok(record)
}

/// Returns the header of an `aes128gcm` body: the salt, the record size, and
/// our public key.
pub fn header(salt: &[u8; 16], as_public: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let key_len = u8::try_from(as_public.len()).map_err(|_| Unspecified)?;
    let mut header = Vec::with_capacity(21 + as_public.len());
    header.extend_from_slice(salt);
    header.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    header.push(key_len);
    header.extend_from_slice(as_public);
    Ok(header)
}

/// Encrypts `message` for `endpoint` using a fresh ephemeral key and salt,
/// returning the request body.
fn encrypt(endpoint: &PushEndpoint, message: Vec<u8>) -> Result<Vec<u8>, Unspecified> {
    let rng = SystemRandom::new();
    let mut salt = [0; 16];
    rng.fill(&mut salt)?;
    let private = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)?;
    let as_public = private.compute_public_key()?;
    let ua_public = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &endpoint.key);
    let (cek, nonce) = agreement::agree_ephemeral(private, &ua_public, |secret| {
        derive(
            secret,
            &endpoint.auth,
            &endpoint.key,
            as_public.as_ref(),
            &salt,
        )
    })??;
    let mut body = header(&salt, as_public.as_ref())?;
    body.extend(seal(&cek, nonce, message)?);
    Ok(body)
}

/// Sends `wake` and returns it with the answer. If it failed, this also returns
/// the reason.
async fn send(client: reqwest::Client, mut wake: Wake) -> (Wake, Outcome, Option<String>) {
    let Ok(body) = body(&wake.endpoint, wake.preview.take()) else {
        let why = "Can't encrypt for this device".to_owned();
        return (wake, Outcome::Failed(None), Some(why));
    };
    let answer = client
        .post(&wake.endpoint.url)
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header("TTL", TTL)
        .header("Urgency", "high")
        .timeout(ANSWER_WITHIN)
        .body(body)
        .send()
        .await;
    match answer {
        Ok(response) if response.status().is_success() => (wake, Outcome::Accepted, None),
        Ok(response)
            if response.status() == reqwest::StatusCode::NOT_FOUND
                || response.status() == reqwest::StatusCode::GONE =>
        {
            (wake, Outcome::Gone, None)
        }
        Ok(response) => {
            let why = format!("the push service answered {}", response.status());
            (wake, Outcome::Failed(retry_after(&response)), Some(why))
        }
        Err(e) => (wake, Outcome::Failed(None), Some(e.to_string())),
    }
}

/// Returns how long the push service wants us to wait before the next push.
fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    let seconds = response.headers().get("Retry-After")?.to_str().ok()?;
    seconds.parse().ok().map(Duration::from_secs)
}

/// Sends pushes in the background and reports the answers.
pub fn spawn<I: Send + 'static>(
    rt: &tokio::runtime::Handle,
    tx_msg: mpsc::Sender<Msg<I>>,
) -> async_mpsc::UnboundedSender<Wake> {
    let (tx, mut rx) = async_mpsc::unbounded_channel::<Wake>();
    rt.spawn(async move {
        let client = reqwest::Client::new();
        let mut sending = JoinSet::new();
        // Track devices with failing endpoints so we only log each failure once.
        let mut failing = HashSet::new();
        loop {
            tokio::select! {
                wake = rx.recv() => {
                    let Some(wake) = wake else { break };
                    sending.spawn(send(client.clone(), wake));
                }
                Some(Ok((Wake { endpoint, push, .. }, outcome, why))) = sending.join_next() => {
                    match why {
                        None => {
                            failing.remove(&push.device);
                        }
                        Some(why) => {
                            if failing.insert(push.device) {
                                tx_msg.tell(Msg::IO(IOEvent::Error(format!(
                                    "Can't wake a device through {}: {why}",
                                    endpoint.url
                                ))));
                            }
                        }
                    }
                    tx_msg.tell(Msg::IO(IOEvent::Pushed(push, outcome)));
                }
            }
        }
    });
    tx
}
