//! The microphone and the speaker for calls. A stream thread opens them and
//! keeps them until the call ends. The streams can't move to other threads.

use crate::ui::Actions;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use tox_client::call_bridge::{FRAME, RATE, Sound};

/// The most sound in milliseconds that waits for the speaker. We drop older
/// sound to keep the delay short.
const MAX_WAITING_MS: usize = 300;

/// The recorded frames that wait for Tox. More are dropped.
const MAX_FRAMES: usize = 10;

/// Linear resampling from one rate to another. It keeps its place between
/// pieces of a stream.
pub struct Resampler {
    from: u32,
    to: u32,
    /// The position of the next output sample, in input samples after `last`.
    at: f64,
    last: f32,
}

impl Resampler {
    pub fn new(from: u32, to: u32) -> Self {
        Self {
            from,
            to,
            at: 0.0,
            last: 0.0,
        }
    }

    /// Resamples the next piece of the stream into `out`.
    pub fn run(&mut self, input: &[f32], out: &mut Vec<f32>) {
        if self.from == self.to {
            out.extend_from_slice(input);
            return;
        }
        let step = f64::from(self.from) / f64::from(self.to);
        let len = input.len() as f64;
        while self.at < len {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "`at` is in 0..len"
            )]
            let index = self.at as usize;
            let before = index.checked_sub(1).map_or(self.last, |i| input[i]);
            let after = input[index];
            #[expect(clippy::cast_possible_truncation, reason = "a fraction from 0 to 1")]
            let part = (self.at - self.at.floor()) as f32;
            out.push(before + (after - before) * part);
            self.at += step;
        }
        self.at -= len;
        self.last = input.last().copied().unwrap_or(self.last);
    }
}

/// Turns interleaved samples into mono.
pub fn mono<T: Copy>(samples: &[T], channels: usize, as_f32: impl Fn(T) -> f32) -> Vec<f32> {
    samples
        .chunks(channels.max(1))
        .map(|frame| frame.iter().map(|s| as_f32(*s)).sum::<f32>() / frame.len() as f32)
        .collect()
}

fn to_i16(sample: f32) -> i16 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to the range of i16"
    )]
    let sample =
        (sample * f32::from(i16::MAX)).clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
    sample
}

/// Turns microphone sound into frames for Tox.
pub struct Recorder {
    tx: mpsc::SyncSender<Vec<i16>>,
    resampler: Resampler,
    frame: Vec<i16>,
}

impl Recorder {
    pub fn new(tx: mpsc::SyncSender<Vec<i16>>, rate: u32) -> Self {
        Self {
            tx,
            resampler: Resampler::new(rate, RATE),
            frame: Vec::with_capacity(FRAME),
        }
    }

    /// Follows the rate of the microphone, which the stream may only tell once
    /// it runs.
    pub fn set_rate(&mut self, rate: u32) {
        if rate != self.resampler.from {
            self.resampler = Resampler::new(rate, RATE);
        }
    }

    /// Takes mono samples from -1 to 1 from the microphone.
    pub fn take(&mut self, mono: &[f32]) {
        let mut resampled = Vec::new();
        self.resampler.run(mono, &mut resampled);
        for sample in resampled {
            self.frame.push(to_i16(sample));
            if self.frame.len() == FRAME {
                let frame = std::mem::replace(&mut self.frame, Vec::with_capacity(FRAME));
                // Tox is behind. Drop the frame.
                drop(self.tx.try_send(frame));
            }
        }
    }
}

/// Sound for the speaker: mono samples from -1 to 1 at the speaker rate.
#[derive(Clone, Default)]
pub struct Speaker {
    waiting: Arc<Mutex<VecDeque<f32>>>,
    /// The rate of the speaker. 0 until it's open.
    rate: Arc<AtomicU32>,
}

impl Speaker {
    /// Plays the next samples. Silence fills the gaps.
    pub fn fill(&self, out: &mut [f32]) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        for sample in out {
            *sample = waiting.pop_front().unwrap_or(0.0);
        }
    }

    pub fn open(&self, rate: u32) {
        self.rate.store(rate, Ordering::Relaxed);
    }

    fn add(&self, samples: Vec<f32>) {
        let max = self.rate.load(Ordering::Relaxed) as usize * MAX_WAITING_MS / 1000;
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.extend(samples);
        let over = waiting.len().saturating_sub(max);
        waiting.drain(..over);
    }

    fn clear(&self) {
        self.rate.store(0, Ordering::Relaxed);
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// The microphone and the speaker of this device.
pub struct DeviceSound {
    actions: Actions,
    speaker: Speaker,
    /// Resampling of played sound. It goes from the call rate to the speaker
    /// rate.
    playing: Option<Resampler>,
    recorded: Option<mpsc::Receiver<Vec<i16>>>,
    /// The thread of the streams. It runs until its sender goes.
    streams: Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>,
}

impl DeviceSound {
    pub fn new(actions: Actions) -> Self {
        Self {
            actions,
            speaker: Speaker::default(),
            playing: None,
            recorded: None,
            streams: None,
        }
    }
}

impl Sound for DeviceSound {
    fn start(&mut self) {
        self.stop();
        let (tx, rx) = mpsc::sync_channel(MAX_FRAMES);
        let (stop, stopped) = mpsc::channel();
        let speaker = self.speaker.clone();
        let actions = self.actions.clone();
        let thread = std::thread::spawn(move || streams::run(tx, speaker, stopped, actions));
        self.recorded = Some(rx);
        self.streams = Some((stop, thread));
    }

    fn stop(&mut self) {
        // Wait for the thread to end. Otherwise it could share the speaker
        // with the next call.
        if let Some((stop, thread)) = self.streams.take() {
            drop(stop);
            if thread.join().is_err() {
                eprintln!("The sound thread panicked");
            }
        }
        self.recorded = None;
        self.playing = None;
        self.speaker.clear();
    }

    fn recorded(&mut self) -> Option<Vec<i16>> {
        self.recorded.as_ref()?.try_recv().ok()
    }

    fn play(&mut self, pcm: &[i16], channels: u8, rate: u32) {
        let to = self.speaker.rate.load(Ordering::Relaxed);
        if to == 0 {
            return;
        }
        let resampler = match &mut self.playing {
            Some(resampler) if resampler.from == rate && resampler.to == to => resampler,
            playing => playing.insert(Resampler::new(rate, to)),
        };
        let mono = mono(pcm, usize::from(channels), |s| {
            f32::from(s) / f32::from(i16::MAX)
        });
        let mut out = Vec::new();
        resampler.run(&mono, &mut out);
        self.speaker.add(out);
    }
}

#[cfg(not(target_os = "android"))]
mod streams {
    use super::{Recorder, Speaker, mono};
    use crate::ui::{Actions, no_device};
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
    use cpal::{FromSample, SampleFormat, SizedSample, Stream};
    use std::sync::mpsc;

    /// Opens the streams and keeps them until `stopped` ends.
    pub fn run(
        tx: mpsc::SyncSender<Vec<i16>>,
        speaker: Speaker,
        stopped: mpsc::Receiver<()>,
        actions: Actions,
    ) {
        let host = cpal::default_host();
        let output = host.default_output_device().and_then(|device| {
            let config = device.default_output_config().ok()?;
            speaker.open(config.sample_rate());
            if config.sample_format() == SampleFormat::I16 {
                play::<i16>(&device, config.config(), speaker.clone())
            } else {
                play::<f32>(&device, config.config(), speaker.clone())
            }
        });
        if output.is_none() {
            no_device(&actions, "speaker");
        }
        let input = host.default_input_device().and_then(|device| {
            let config = device.default_input_config().ok()?;
            let recorder = Recorder::new(tx, config.sample_rate());
            if config.sample_format() == SampleFormat::I16 {
                record::<i16>(&device, config.config(), recorder)
            } else {
                record::<f32>(&device, config.config(), recorder)
            }
        });
        if input.is_none() {
            no_device(&actions, "microphone");
        }
        // Play until the call ends.
        while stopped.recv().is_ok() {}
        drop((input, output));
    }

    fn play<T: SizedSample + FromSample<f32>>(
        device: &cpal::Device,
        config: cpal::StreamConfig,
        speaker: Speaker,
    ) -> Option<Stream> {
        let channels = usize::from(config.channels);
        let mut buffer = Vec::new();
        let stream = device
            .build_output_stream::<T, _, _>(
                config,
                move |out, _| {
                    buffer.resize(out.len() / channels.max(1), 0.0);
                    speaker.fill(&mut buffer);
                    for (frame, sample) in out.chunks_mut(channels.max(1)).zip(&buffer) {
                        frame.fill(T::from_sample(*sample));
                    }
                },
                |e| eprintln!("Speaker: {e}"),
                None,
            )
            .ok()?;
        stream.play().ok()?;
        Some(stream)
    }

    fn record<T: SizedSample>(
        device: &cpal::Device,
        config: cpal::StreamConfig,
        mut recorder: Recorder,
    ) -> Option<Stream>
    where
        f32: FromSample<T>,
    {
        let channels = usize::from(config.channels);
        let stream = device
            .build_input_stream::<T, _, _>(
                config,
                move |data, _| recorder.take(&mono(data, channels, |s: T| s.to_sample::<f32>())),
                |e| eprintln!("Microphone: {e}"),
                None,
            )
            .ok()?;
        stream.play().ok()?;
        Some(stream)
    }
}

#[cfg(target_os = "android")]
mod streams {
    use super::{Recorder, Speaker};
    use crate::ui::{Actions, no_device};
    use ndk::audio::{
        AudioCallbackResult, AudioContentType, AudioDirection, AudioFormat, AudioInputPreset,
        AudioPerformanceMode, AudioStream, AudioStreamBuilder, AudioUsage,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;
    use tox_client::call_bridge::RATE;

    /// The time between checks for the microphone permission and for lost
    /// streams.
    const RETRY: Duration = Duration::from_millis(500);

    /// Opens the streams and keeps them until `stopped` ends. Android asks for
    /// the microphone first. The microphone opens once we may use it. AAudio
    /// stops the streams when the sound goes elsewhere, e.g. to a headset.
    /// Then we open them again.
    pub fn run(
        tx: mpsc::SyncSender<Vec<i16>>,
        speaker: Speaker,
        stopped: mpsc::Receiver<()>,
        actions: Actions,
    ) {
        crate::android::in_call(true);
        let lost = Arc::new(AtomicBool::new(false));
        let (mut output, mut input) = (None, None);
        // We tell about a missing device once.
        let (mut no_speaker, mut no_microphone) = (false, false);
        let mut asked = false;
        loop {
            if lost.swap(false, Ordering::Relaxed) {
                (output, input) = (None, None);
            }
            if output.is_none() {
                output = play(&speaker, &lost);
                if output.is_none() && !no_speaker {
                    no_device(&actions, "speaker");
                    no_speaker = true;
                }
            }
            if input.is_none() && crate::android::microphone(!asked) {
                input = record(Recorder::new(tx.clone(), RATE), &lost);
                if input.is_none() && !no_microphone {
                    no_device(&actions, "microphone");
                    no_microphone = true;
                }
            }
            asked = true;
            match stopped.recv_timeout(RETRY) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        for stream in [input, output].into_iter().flatten() {
            if let Err(e) = stream.request_stop() {
                log::warn!("Can't stop the sound: {e}");
            }
        }
        crate::android::in_call(false);
    }

    /// Returns a builder for a mono stream. A stream from it sets `lost` when
    /// AAudio stops it.
    fn builder(direction: AudioDirection, lost: &Arc<AtomicBool>) -> Option<AudioStreamBuilder> {
        let lost = lost.clone();
        let builder = AudioStreamBuilder::new().ok()?;
        Some(
            builder
                .direction(direction)
                .format(AudioFormat::PCM_I16)
                .channel_count(1)
                .sample_rate(i32::try_from(RATE).ok()?)
                .performance_mode(AudioPerformanceMode::LowLatency)
                .error_callback(Box::new(move |_, e| {
                    log::warn!("Lost a sound stream: {e}");
                    lost.store(true, Ordering::Relaxed);
                })),
        )
    }

    /// Returns the samples of a stream callback.
    ///
    /// # Safety
    ///
    /// `data` is null or holds `frames` i16 samples for the lifetime `'a`.
    #[expect(unsafe_code, reason = "AAudio passes its buffer as a pointer")]
    unsafe fn samples<'a>(data: *mut std::ffi::c_void, frames: i32) -> &'a mut [i16] {
        let len = usize::try_from(frames).unwrap_or(0);
        if data.is_null() {
            return &mut [];
        }
        // SAFETY: the caller passes the buffer of AAudio.
        unsafe { std::slice::from_raw_parts_mut(data.cast::<i16>(), len) }
    }

    fn play(speaker: &Speaker, lost: &Arc<AtomicBool>) -> Option<AudioStream> {
        let mut buffer = Vec::new();
        let callback_speaker = speaker.clone();
        let stream = builder(AudioDirection::Output, lost)?
            .usage(AudioUsage::VoiceCommunication)
            .content_type(AudioContentType::Speech)
            .data_callback(Box::new(move |_, data, frames| {
                // SAFETY: the buffer of a mono i16 stream has `frames` samples.
                #[expect(unsafe_code, reason = "AAudio passes its buffer as a pointer")]
                let out = unsafe { samples(data, frames) };
                buffer.resize(out.len(), 0.0);
                callback_speaker.fill(&mut buffer);
                for (sample, played) in out.iter_mut().zip(&buffer) {
                    *sample = super::to_i16(*played);
                }
                AudioCallbackResult::Continue
            }))
            .open_stream()
            .ok()?;
        speaker.open(u32::try_from(stream.sample_rate()).ok()?);
        stream.request_start().ok()?;
        Some(stream)
    }

    fn record(mut recorder: Recorder, lost: &Arc<AtomicBool>) -> Option<AudioStream> {
        let mut buffer = Vec::new();
        let stream = builder(AudioDirection::Input, lost)?
            .input_preset(AudioInputPreset::VoiceCommunication)
            .data_callback(Box::new(move |stream, data, frames| {
                recorder.set_rate(u32::try_from(stream.sample_rate()).unwrap_or(RATE));
                // SAFETY: the buffer of a mono i16 stream has `frames` samples.
                #[expect(unsafe_code, reason = "AAudio passes its buffer as a pointer")]
                let recorded = unsafe { samples(data, frames) };
                buffer.clear();
                buffer.extend(recorded.iter().map(|s| f32::from(*s) / f32::from(i16::MAX)));
                recorder.take(&buffer);
                AudioCallbackResult::Continue
            }))
            .open_stream()
            .ok()?;
        stream.request_start().ok()?;
        Some(stream)
    }
}
