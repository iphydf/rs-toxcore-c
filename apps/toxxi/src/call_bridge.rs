//! Account calls in the Tox thread. toxxi has no audio or video of its own. It
//! connects each friend call to a call with one of the account devices and
//! passes frames between the two calls.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use toxcore::tox::Tox;
use toxcore::toxav::ToxAv;
use toxcore::toxav::bit_rate::{AUDIO_BIT_RATE, VIDEO_BIT_RATE, VideoBitRates};
use toxcore::toxav::events::{AvEvent, AvEvents};
use toxcore::types::{AvBitRate, AvCallControl, AvFriendCallState, FriendNumber, Result};

/// Call events for the model. These are only about calls with friends: calls
/// with devices are part of the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallEvent {
    Ringing {
        friend: FriendNumber,
        video: bool,
    },
    /// Connected to a device.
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
    /// Friends' calls ringing here.
    ringing: HashSet<FriendNumber>,
    /// Calls placed for a device, by friend: the device to call once the friend
    /// answers, and whether to use video.
    placed: HashMap<FriendNumber, (FriendNumber, bool)>,
    /// Maps each end of a bridged call to the other end (friend to device and
    /// device to friend).
    peers: HashMap<FriendNumber, FriendNumber>,
    /// The friend ends of `peers`.
    friends: HashSet<FriendNumber>,
    video_bit_rates: VideoBitRates,
}

impl<'a> CallBridge<'a> {
    pub fn new(tox: &'a Tox) -> Result<Self> {
        Ok(Self {
            av: ToxAv::new(tox, AvEvents::default())?,
            ringing: HashSet::new(),
            placed: HashMap::new(),
            peers: HashMap::new(),
            friends: HashSet::new(),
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
        #[expect(clippy::let_underscore_must_use, reason = "the rate stays as it was")]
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
        let bit_rate = if video { VIDEO_BIT_RATE } else { AvBitRate(0) };
        if self.ringing.remove(&friend) {
            if self.av.answer(friend, AUDIO_BIT_RATE, bit_rate).is_err() {
                return vec![CallEvent::Ended { friend }];
            }
            self.video_bit_rates.started(friend, bit_rate);
            return self.call_device(friend, device, video);
        }
        if self.peers.contains_key(&friend) || self.placed.contains_key(&friend) {
            return Vec::new();
        }
        if self.av.call(friend, AUDIO_BIT_RATE, bit_rate).is_err() {
            return vec![CallEvent::Ended { friend }];
        }
        self.video_bit_rates.started(friend, bit_rate);
        self.placed.insert(friend, (device, video));
        Vec::new()
    }

    /// Ends the call with `friend`, and the device call bridged to it.
    pub fn hang_up(&mut self, friend: FriendNumber) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "there's nothing to cancel if the call has ended"
        )]
        let _ = self.av.call_control(friend, AvCallControl::Cancel);
        self.forget(friend);
    }

    fn call_device(
        &mut self,
        friend: FriendNumber,
        device: FriendNumber,
        video: bool,
    ) -> Vec<CallEvent> {
        let bit_rate = if video { VIDEO_BIT_RATE } else { AvBitRate(0) };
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

    /// Forgets both ends of the call that `number` is in, and ends the other
    /// end.
    fn forget(&mut self, number: FriendNumber) {
        self.ringing.remove(&number);
        self.placed.remove(&number);
        self.friends.remove(&number);
        self.video_bit_rates.forget(number);
        if let Some(peer) = self.peers.remove(&number) {
            self.peers.remove(&peer);
            self.friends.remove(&peer);
            self.video_bit_rates.forget(peer);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "there's nothing to cancel if the call has ended"
            )]
            let _ = self.av.call_control(peer, AvCallControl::Cancel);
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
                        || self.friends.contains(&friend);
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
                // Only send video to one end while the other end sends video.
                if let Some(&peer) = self.peers.get(&number) {
                    let sending = state.contains(AvFriendCallState::SENDING_V);
                    if sending != self.video_bit_rates.sending(peer) {
                        let bit_rate = if sending {
                            VIDEO_BIT_RATE
                        } else {
                            AvBitRate(0)
                        };
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "the rate stays as it was"
                        )]
                        let _ = self.video_bit_rates.set(&self.av, peer, bit_rate);
                    }
                }
                Vec::new()
            }
            AvEvent::VideoBitRate { friend, bit_rate } => {
                #[expect(clippy::let_underscore_must_use, reason = "the rate stays as it was")]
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
                        reason = "the frame is dropped, like a lost one"
                    )]
                    let _ = self
                        .av
                        .audio_send_frame(peer, &pcm, channels, sampling_rate);
                }
                Vec::new()
            }
            AvEvent::Video { friend, frame } => {
                if let Some(&peer) = self.peers.get(&friend)
                    && self.video_bit_rates.sending(peer)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the frame is dropped, like a lost one"
                    )]
                    let _ = self.av.video_send_frame(
                        peer,
                        frame.width,
                        frame.height,
                        &frame.y,
                        &frame.u,
                        &frame.v,
                    );
                }
                Vec::new()
            }
        }
    }
}
