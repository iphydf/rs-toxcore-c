use rtox::sound::{Recorder, mono};
use std::sync::mpsc;
use tox_client::call_bridge::FRAME;

#[test]
fn the_microphone_becomes_20_ms_frames_at_48_khz() {
    let (tx, rx) = mpsc::sync_channel(100);
    let mut recorder = Recorder::new(tx, 44_100);
    // Record a second of stereo sound in small pieces.
    let second: Vec<i16> = (0..2 * 44_100).map(|n| (n % 100) as i16).collect();
    for piece in second.chunks(2 * 441) {
        recorder.take(&mono(piece, 2, |s| f32::from(s) / f32::from(i16::MAX)));
    }
    let frames: Vec<Vec<i16>> = rx.try_iter().collect();
    assert!((49..=50).contains(&frames.len()), "{} frames", frames.len());
    assert!(frames.iter().all(|frame| frame.len() == FRAME));
}
