use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tox_client::call_bridge::{FRAME, Frame, Media, RATE, Sound, Video};
use tox_client::sync::calls;
use toxcore::types::{AvHeight, AvWidth};
use toxxi_testing::tester::{TestClient, TestHarness};

/// Fake sound. The microphone records a tone.
#[derive(Clone, Default)]
struct Tone {
    on: Arc<Mutex<Option<Instant>>>,
    played: Arc<Mutex<Vec<i16>>>,
}

impl Tone {
    /// Returns the loudest played sample.
    fn loudest(&self) -> i16 {
        let played = self.played.lock().unwrap();
        played.iter().map(|s| s.saturating_abs()).max().unwrap_or(0)
    }
}

impl Sound for Tone {
    fn start(&mut self) {
        *self.on.lock().unwrap() = Some(Instant::now());
    }

    fn stop(&mut self) {
        *self.on.lock().unwrap() = None;
    }

    fn recorded(&mut self) -> Option<Vec<i16>> {
        let mut on = self.on.lock().unwrap();
        let since = (*on)?;
        // Record a frame every 20 ms.
        if since.elapsed() < Duration::from_millis(20) {
            return None;
        }
        *on = Some(since + Duration::from_millis(20));
        Some(
            (0..FRAME)
                .map(|n| {
                    let t = n as f32 / RATE as f32;
                    ((t * 440.0 * std::f32::consts::TAU).sin() * 8000.0) as i16
                })
                .collect(),
        )
    }

    fn play(&mut self, pcm: &[i16], _channels: u8, _rate: u32) {
        self.played.lock().unwrap().extend_from_slice(pcm);
    }
}

const WIDTH: u16 = 160;
const HEIGHT: u16 = 120;

/// Fake video. The camera films a grey picture, and the screen keeps the size
/// of the last frame.
#[derive(Clone, Default)]
struct Picture {
    filming: Arc<Mutex<Option<Instant>>>,
    shown: Arc<Mutex<Option<(u16, u16)>>>,
}

impl Video for Picture {
    fn film(&mut self, on: bool) {
        *self.filming.lock().unwrap() = on.then(Instant::now);
    }

    fn filmed(&mut self) -> Option<Frame> {
        let mut filming = self.filming.lock().unwrap();
        let since = (*filming)?;
        // Film 15 frames per second.
        if since.elapsed() < Duration::from_millis(66) {
            return None;
        }
        *filming = Some(Instant::now());
        let (width, height) = (usize::from(WIDTH), usize::from(HEIGHT));
        Some(Frame {
            width: AvWidth(WIDTH),
            height: AvHeight(HEIGHT),
            y: vec![128; width * height],
            u: vec![128; width * height / 4],
            v: vec![128; width * height / 4],
        })
    }

    fn show(&mut self, frame: Option<Frame>) {
        *self.shown.lock().unwrap() = frame.map(|frame| (frame.width.0, frame.height.0));
    }
}

fn media(tone: &Tone, picture: &Picture) -> Media {
    Media {
        sound: Some(Box::new(tone.clone())),
        video: Some(Box::new(picture.clone())),
    }
}

fn act(
    client: &mut TestClient,
    act: impl FnOnce(&mut toxxi::model::Model) -> Vec<tox_client::msg::Cmd>,
) {
    let cmds = act(&mut client.model);
    client.ctx.runtime.execute(&mut client.model, cmds);
}

#[tokio::test]
async fn friends_see_and_hear_each_other_in_a_call() {
    let (alice, bob) = (
        (Tone::default(), Picture::default()),
        (Tone::default(), Picture::default()),
    );
    let mut h = TestHarness::with_media(vec![media(&alice.0, &alice.1), media(&bob.0, &bob.1)]);
    h.link_all().await;
    let alice_pk = h.clients[0].tox_id.public_key();
    let bob_pk = h.clients[1].tox_id.public_key();

    act(&mut h.clients[0], |model| calls::take(model, bob_pk, true));
    h.wait_for(
        |clients| calls::ringing_here(&clients[1].model) == vec![(alice_pk, true)],
        Duration::from_secs(30),
    )
    .await
    .expect("Bob's client didn't ring");
    act(&mut h.clients[1], |model| {
        calls::take(model, alice_pk, true)
    });

    let seen = Some((WIDTH, HEIGHT));
    h.wait_for(
        |_| {
            alice.0.loudest() > 1000
                && bob.0.loudest() > 1000
                && *alice.1.shown.lock().unwrap() == seen
                && *bob.1.shown.lock().unwrap() == seen
        },
        Duration::from_secs(30),
    )
    .await
    .expect("they didn't see and hear each other");
    for client in &h.clients {
        let call = client.model.session.call.clone().unwrap();
        assert!(call.connected_at.is_some());
    }

    act(&mut h.clients[0], |model| calls::film(model, false));
    h.wait_for(
        |_| bob.1.shown.lock().unwrap().is_none(),
        Duration::from_secs(30),
    )
    .await
    .expect("Bob still sees Alice");
    act(&mut h.clients[1], |model| calls::film(model, false));
    h.wait_for(
        |_| alice.1.shown.lock().unwrap().is_none(),
        Duration::from_secs(30),
    )
    .await
    .expect("Alice still sees Bob");

    act(&mut h.clients[0], |model| calls::hang_up(model, bob_pk));
    h.wait_for(
        |clients| {
            clients
                .iter()
                .all(|client| client.model.session.call.is_none())
        },
        Duration::from_secs(30),
    )
    .await
    .expect("the call didn't end on both sides");
    for (tone, picture) in [alice, bob] {
        assert!(tone.on.lock().unwrap().is_none());
        assert!(picture.filming.lock().unwrap().is_none());
        assert!(picture.shown.lock().unwrap().is_none());
    }
}
