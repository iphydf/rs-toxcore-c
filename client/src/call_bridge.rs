//! Account calls in the Tox thread. A client without media connects each
//! friend call to a call with one of the account devices and passes frames
//! between the two calls. A client with a microphone and a speaker, and maybe
//! a camera, also takes calls itself.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use toxcore::tox::Tox;
use toxcore::toxav::ToxAv;
use toxcore::toxav::bit_rate::{AUDIO_BIT_RATE, VIDEO_BIT_RATE, VideoBitRates};
pub use toxcore::toxav::events::Frame;
use toxcore::toxav::events::{AvEvent, AvEvents};
use toxcore::types::{
    AvBitRate, AvCallControl, AvChannels, AvFriendCallState, AvSamplingRate, FriendNumber, Result,
};

/// The rate of recorded sound in Hz.
pub const RATE: u32 = 48_000;

/// The samples in a recorded frame: 20 ms at `RATE`.
pub const FRAME: usize = 960;

/// Microphone and speaker for calls.
pub trait Sound: Send {
    /// Starts recording and playing.
    fn start(&mut self);
    /// Stops recording and playing.
    fn stop(&mut self);
    /// Takes the next recorded frame: `FRAME` samples of mono sound at `RATE`.
    fn recorded(&mut self) -> Option<Vec<i16>>;
    /// Plays sound from the call. `pcm` has `channels` interleaved channels at
    /// `rate` Hz.
    fn play(&mut self, pcm: &[i16], channels: u8, rate: u32);
}

/// Camera and screen for video calls. Frames are I420: a Y plane, then U and
/// V planes of half the width and height.
pub trait Video: Send {
    /// Starts or stops filming.
    fn film(&mut self, on: bool);
    /// Takes the next frame from the camera.
    fn filmed(&mut self) -> Option<Frame>;
    /// Shows a frame from the friend. `None` clears the screen after the video
    /// stopped.
    fn show(&mut self, frame: Option<Frame>);
}

/// The microphone, speaker, camera and screen of a client that takes calls
/// itself. Without them, the client only connects calls to devices.
#[derive(Default)]
pub struct Media {
    pub sound: Option<Box<dyn Sound>>,
    pub video: Option<Box<dyn Video>>,
}

impl Media {
    fn start(&mut self, filming: bool) {
        if let Some(sound) = &mut self.sound {
            sound.start();
        }
        self.film(filming);
    }

    fn film(&mut self, on: bool) {
        if let Some(video) = &mut self.video {
            video.film(on);
        }
    }

    fn stop(&mut self) {
        if let Some(sound) = &mut self.sound {
            sound.stop();
        }
        self.film(false);
        if let Some(video) = &mut self.video {
            video.show(None);
        }
    }
}

/// A call on the media of this device.
struct Own {
    friend: FriendNumber,
    answered: bool,
    muted: bool,
    /// True if we send video.
    filming: bool,
    /// True until toxav reports the end of the video from the friend. Frames
    /// on the way still come after that.
    friend_films: bool,
}

fn video_bit_rate(video: bool) -> AvBitRate {
    if video { VIDEO_BIT_RATE } else { AvBitRate(0) }
}

/// Call events for the model. These are only about calls with friends: calls
/// with devices are part of the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallEvent {
    Ringing {
        friend: FriendNumber,
        video: bool,
    },
    /// Connected the friend to a device or to our own media.
    Connected {
        friend: FriendNumber,
    },
    Ended {
        friend: FriendNumber,
    },
}

impl CallEvent {
    pub fn friend(&self) -> FriendNumber {
        match self {
            Self::Ringing { friend, .. } | Self::Connected { friend } | Self::Ended { friend } => {
                *friend
            }
        }
    }
}

pub struct CallBridge<'a> {
    av: ToxAv<'a, AvEvents>,
    /// Incoming friend calls currently ringing.
    ringing: HashSet<FriendNumber>,
    /// Outgoing friend calls waiting for an answer, mapped to `(device, video)`.
    placed: HashMap<FriendNumber, (FriendNumber, bool)>,
    /// Both sides of each bridged call (friend -> device and device -> friend).
    peers: HashMap<FriendNumber, FriendNumber>,
    /// The friend side of each pair in `peers`.
    friends: HashSet<FriendNumber>,
    own: Option<Own>,
    media: &'a mut Media,
    video_bit_rates: VideoBitRates,
}

impl Drop for CallBridge<'_> {
    fn drop(&mut self) {
        // Hang up before Tox stops.
        if let Some(own) = &self.own {
            let friend = own.friend;
            self.hang_up(friend);
        }
    }
}

impl<'a> CallBridge<'a> {
    pub fn new(tox: &'a Tox, media: &'a mut Media) -> Result<Self> {
        Ok(Self {
            av: ToxAv::new(tox, AvEvents::default())?,
            ringing: HashSet::new(),
            placed: HashMap::new(),
            peers: HashMap::new(),
            friends: HashSet::new(),
            own: None,
            media,
            video_bit_rates: VideoBitRates::default(),
        })
    }

    pub fn iteration_interval(&self) -> Duration {
        Duration::from_millis(self.av.iteration_interval().into())
    }

    pub fn iterate(&mut self) -> Vec<CallEvent> {
        self.av.iterate();
        let mut events = Vec::new();
        for event in std::mem::take(&mut self.av.handler_mut().0) {
            events.extend(self.handle(event));
        }
        if let Some(sound) = &mut self.media.sound {
            while let Some(pcm) = sound.recorded() {
                if let Some(own) = self.own.as_ref().filter(|own| own.answered && !own.muted) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "drop frame on send failure"
                    )]
                    let _ = self.av.audio_send_frame(
                        own.friend,
                        &pcm,
                        AvChannels(1),
                        AvSamplingRate(RATE),
                    );
                }
            }
        }
        if let Some(video) = &mut self.media.video {
            while let Some(frame) = video.filmed() {
                if let Some(own) = self.own.as_ref().filter(|own| own.answered && own.filming) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "drop frame on send failure"
                    )]
                    let _ = self.av.video_send_frame(
                        own.friend,
                        frame.width,
                        frame.height,
                        &frame.y,
                        &frame.u,
                        &frame.v,
                    );
                }
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "keep previous bit rate on error"
        )]
        let _ = self.video_bit_rates.raise(&self.av);
        events
    }

    /// Answers the call from `friend` if it's ringing here, otherwise places
    /// one. Then calls `device` once that call is connected.
    pub fn connect(
        &mut self,
        friend: FriendNumber,
        device: FriendNumber,
        video: bool,
    ) -> Vec<CallEvent> {
        let bit_rate = video_bit_rate(video);
        if self.ringing.remove(&friend) {
            if self.av.answer(friend, AUDIO_BIT_RATE, bit_rate).is_err() {
                self.cancel(friend);
                return vec![CallEvent::Ended { friend }];
            }
            self.video_bit_rates.started(friend, bit_rate);
            return self.call_device(friend, device, video);
        }
        if self.busy(friend) {
            return Vec::new();
        }
        if self.av.call(friend, AUDIO_BIT_RATE, bit_rate).is_err() {
            return vec![CallEvent::Ended { friend }];
        }
        self.video_bit_rates.started(friend, bit_rate);
        self.placed.insert(friend, (device, video));
        Vec::new()
    }

    /// Answers or places the call with `friend`, with video if `video`. We
    /// use our own media.
    pub fn take(&mut self, friend: FriendNumber, video: bool) -> Result<Vec<CallEvent>> {
        if self.own.is_some() || self.busy(friend) {
            return Ok(Vec::new());
        }
        let answered = self.ringing.remove(&friend);
        let bit_rate = video_bit_rate(video);
        if answered {
            self.av
                .answer(friend, AUDIO_BIT_RATE, bit_rate)
                .inspect_err(|_| self.cancel(friend))?;
        } else {
            self.av.call(friend, AUDIO_BIT_RATE, bit_rate)?;
        }
        self.video_bit_rates.started(friend, bit_rate);
        self.own = Some(Own {
            friend,
            answered: false,
            muted: false,
            filming: video,
            friend_films: true,
        });
        Ok(if answered {
            self.answered(friend)
        } else {
            Vec::new()
        })
    }

    /// Turns the camera on or off.
    pub fn film(&mut self, on: bool) -> Result<()> {
        let Some(own) = &mut self.own else {
            return Ok(());
        };
        self.video_bit_rates
            .set(&self.av, own.friend, video_bit_rate(on))?;
        own.filming = on;
        if own.answered {
            self.media.film(on);
        }
        Ok(())
    }

    /// Turns the microphone off or on.
    pub fn mute(&mut self, muted: bool) {
        if let Some(own) = &mut self.own {
            own.muted = muted;
        }
    }

    /// Hangs up the call with `friend` and any bridged device call.
    pub fn hang_up(&mut self, friend: FriendNumber) {
        self.cancel(friend);
        self.forget(friend);
    }

    /// Ends the call with `friend` in toxav.
    fn cancel(&self, friend: FriendNumber) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "ignore errors when the call already ended"
        )]
        let _ = self.av.call_control(friend, AvCallControl::Cancel);
    }

    /// Returns true if `friend` is in a call through us.
    fn busy(&self, friend: FriendNumber) -> bool {
        self.peers.contains_key(&friend) || self.placed.contains_key(&friend)
    }

    /// Starts the media when `friend` answers.
    fn answered(&mut self, friend: FriendNumber) -> Vec<CallEvent> {
        match &mut self.own {
            Some(own) if own.friend == friend && !own.answered => {
                own.answered = true;
                let filming = own.filming;
                self.media.start(filming);
                vec![CallEvent::Connected { friend }]
            }
            Some(_) | None => Vec::new(),
        }
    }

    fn call_device(
        &mut self,
        friend: FriendNumber,
        device: FriendNumber,
        video: bool,
    ) -> Vec<CallEvent> {
        let bit_rate = video_bit_rate(video);
        if self.av.call(device, AUDIO_BIT_RATE, bit_rate).is_err() {
            self.hang_up(friend);
            return vec![CallEvent::Ended { friend }];
        }
        self.video_bit_rates.started(device, bit_rate);
        self.peers.insert(friend, device);
        self.peers.insert(device, friend);
        self.friends.insert(friend);
        vec![CallEvent::Connected { friend }]
    }

    /// Drops call state for `number` and hangs up the bridged peer if there is
    /// one.
    fn forget(&mut self, number: FriendNumber) {
        if self.own.as_ref().is_some_and(|own| own.friend == number) {
            self.own = None;
            self.media.stop();
        }
        self.ringing.remove(&number);
        self.placed.remove(&number);
        self.friends.remove(&number);
        self.video_bit_rates.forget(number);
        if let Some(peer) = self.peers.remove(&number) {
            self.peers.remove(&peer);
            self.friends.remove(&peer);
            self.video_bit_rates.forget(peer);
            self.cancel(peer);
        }
    }

    fn handle(&mut self, event: AvEvent) -> Vec<CallEvent> {
        match event {
            AvEvent::Call { friend, video } => {
                self.ringing.insert(friend);
                vec![CallEvent::Ringing { friend, video }]
            }
            AvEvent::CallState {
                friend: number,
                state,
            } => {
                let ended = state.contains(AvFriendCallState::ERROR)
                    || state.contains(AvFriendCallState::FINISHED);
                if ended {
                    // Report the end of a device call as the end of the friend
                    // call.
                    let friend = match self.peers.get(&number) {
                        Some(peer) if !self.friends.contains(&number) => *peer,
                        _ => number,
                    };
                    let known = self.ringing.contains(&friend)
                        || self.placed.contains_key(&friend)
                        || self.friends.contains(&friend)
                        || self.own.as_ref().is_some_and(|own| own.friend == friend);
                    self.forget(number);
                    return if known {
                        vec![CallEvent::Ended { friend }]
                    } else {
                        Vec::new()
                    };
                }
                if let Some((device, video)) = self.placed.remove(&number) {
                    // The friend answered.
                    return self.call_device(number, device, video);
                }
                if let Some(own) = &mut self.own
                    && own.friend == number
                {
                    let films = state.contains(AvFriendCallState::SENDING_V);
                    if own.friend_films
                        && !films
                        && let Some(video) = &mut self.media.video
                    {
                        video.show(None);
                    }
                    own.friend_films = films;
                    return self.answered(number);
                }
                // Only send video to one end while the other end sends video.
                if let Some(&peer) = self.peers.get(&number) {
                    let sending = state.contains(AvFriendCallState::SENDING_V);
                    if sending != self.video_bit_rates.sending(peer) {
                        let bit_rate = video_bit_rate(sending);
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "keep previous bit rate on error"
                        )]
                        let _ = self.video_bit_rates.set(&self.av, peer, bit_rate);
                    }
                }
                Vec::new()
            }
            AvEvent::VideoBitRate { friend, bit_rate } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "keep previous bit rate on error"
                )]
                let _ = self.video_bit_rates.lost(&self.av, friend, bit_rate);
                Vec::new()
            }
            AvEvent::Audio {
                friend,
                pcm,
                channels,
                sampling_rate,
            } => {
                if let Some(&peer) = self.peers.get(&friend) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "drop frame on send failure"
                    )]
                    let _ = self
                        .av
                        .audio_send_frame(peer, &pcm, channels, sampling_rate);
                } else if let Some(sound) = &mut self.media.sound
                    && self.own.as_ref().is_some_and(|own| own.friend == friend)
                {
                    sound.play(&pcm, channels.0, sampling_rate.0);
                }
                Vec::new()
            }
            AvEvent::Video { friend, frame } => {
                if let Some(&peer) = self.peers.get(&friend)
                    && self.video_bit_rates.sending(peer)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "drop frame on send failure"
                    )]
                    let _ = self.av.video_send_frame(
                        peer,
                        frame.width,
                        frame.height,
                        &frame.y,
                        &frame.u,
                        &frame.v,
                    );
                } else if self
                    .own
                    .as_ref()
                    .is_some_and(|own| own.friend == friend && own.friend_films)
                    && let Some(video) = &mut self.media.video
                {
                    video.show(Some(frame));
                }
                Vec::new()
            }
        }
    }
}
