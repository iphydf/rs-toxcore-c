use tox_client::model::{FriendInfo, WindowId};
use tox_client::msg::{Cmd, ToxAction, ToxEvent};
use tox_client::sync::calls;
use tox_client::sync::event::{Content, GraphId};
use toxcore::tox::Connection;
use toxcore::types::PublicKey;
use toxxi::msg::Msg;
use toxxi_testing::network::{Network, model};

const HOME: PublicKey = PublicKey([1u8; 32]);
const DEVICE: PublicKey = PublicKey([2u8; 32]);
const BOB: PublicKey = PublicKey([3u8; 32]);

fn home_with_bob() -> (Network, usize) {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    net.peers[home].model.domain.friends.insert(
        BOB,
        FriendInfo {
            name: "Bob".to_owned(),
            public_key: Some(BOB),
            status_message: String::new(),
            connection: Connection::Udp,
            is_typing: false,
            last_online: None,
        },
    );
    (net, home)
}

/// Returns the last entry in the chat of `peer` with Bob.
fn last(net: &Network, peer: usize) -> Option<String> {
    let conv = net.peers[peer]
        .model
        .domain
        .conversations
        .get(&WindowId::Friend(BOB))?;
    conv.messages.last()?.content.as_text().map(str::to_owned)
}

/// Returns true if `peer` asked Tox for `action` since the last check.
fn did(net: &mut Network, peer: usize, action: ToxAction) -> bool {
    std::mem::take(&mut net.peers[peer].done).contains(&Cmd::Tox(action))
}

fn ringing(net: &mut Network, peer: usize, friend: PublicKey) {
    net.send(
        peer,
        Msg::Tox(ToxEvent::CallRinging {
            friend,
            video: false,
        }),
    );
}

/// Returns the recorded ends of Bob's calls: duration and declined.
fn ends(net: &Network, home: usize) -> Vec<(Option<u64>, bool)> {
    net.peers[home]
        .model
        .events
        .graph(&GraphId::friend(&HOME, &BOB))
        .iter()
        .filter_map(|(_, event)| match event.content {
            Content::CallEnded {
                duration, declined, ..
            } => Some((duration, declined)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_home_with_sound_answers_a_call_itself() {
    let (mut net, home) = home_with_bob();
    ringing(&mut net, home, BOB);
    assert_eq!(
        calls::ringing_here(&net.peers[home].model),
        vec![(BOB, false)]
    );

    net.act(home, |model| calls::take(model, BOB, false));
    assert!(did(
        &mut net,
        home,
        ToxAction::CallTake {
            friend: BOB,
            video: false,
        }
    ));
    let call = net.peers[home].model.session.call.clone().unwrap();
    assert!(!call.outgoing);
    assert!(calls::ringing_here(&net.peers[home].model).is_empty());

    net.send(home, Msg::Tox(ToxEvent::CallConnected(BOB)));
    let call = net.peers[home].model.session.call.clone().unwrap();
    assert!(call.connected_at.is_some());

    net.send(home, Msg::Tox(ToxEvent::CallEnded(BOB)));
    assert!(net.peers[home].model.session.call.is_none());
    assert!(matches!(ends(&net, home)[..], [(Some(_), false)]));
    assert_eq!(last(&net, home).as_deref(), Some("Call, 0:00"));
}

#[test]
fn a_home_with_sound_calls_a_friend() {
    let (mut net, home) = home_with_bob();
    net.act(home, |model| calls::take(model, BOB, false));
    assert!(did(
        &mut net,
        home,
        ToxAction::CallTake {
            friend: BOB,
            video: false,
        }
    ));
    assert!(net.peers[home].model.session.call.clone().unwrap().outgoing);
}

#[test]
fn hanging_up_on_a_ringing_call_declines_it() {
    let (mut net, home) = home_with_bob();
    ringing(&mut net, home, BOB);
    net.act(home, |model| calls::hang_up(model, BOB));
    assert!(did(&mut net, home, ToxAction::CallHangUp(BOB)));
    assert_eq!(ends(&net, home), vec![(None, true)]);
    assert_eq!(last(&net, home).as_deref(), Some("Call, declined"));
}

#[test]
fn a_call_that_nobody_answers_is_missed() {
    let (mut net, home) = home_with_bob();
    ringing(&mut net, home, BOB);
    assert_eq!(last(&net, home).as_deref(), Some("Call"));
    net.send(home, Msg::Tox(ToxEvent::CallEnded(BOB)));
    assert_eq!(last(&net, home).as_deref(), Some("Missed call"));
}

fn linked() -> (Network, usize, usize) {
    let (mut net, home) = home_with_bob();
    let device = net.add(model("Device", DEVICE));
    net.enter(home, "/device pair");
    let link = net.peers[home].model.ui.qr.take().expect("no pairing link");
    net.enter(device, &format!("/link {link}"));
    net.tick();
    (net, home, device)
}

#[test]
fn a_linked_device_takes_a_call_through_the_home() {
    let (mut net, home, device) = linked();
    ringing(&mut net, home, BOB);
    assert_eq!(
        calls::ringing_here(&net.peers[device].model),
        vec![(BOB, false)]
    );

    net.act(device, |model| calls::take(model, BOB, false));
    assert!(did(
        &mut net,
        home,
        ToxAction::CallConnect {
            friend: BOB,
            device: DEVICE,
            video: false,
        }
    ));
    // The home answers Bob and calls the device to connect Bob.
    net.send(home, Msg::Tox(ToxEvent::CallConnected(BOB)));
    ringing(&mut net, device, HOME);
    assert!(did(
        &mut net,
        device,
        ToxAction::CallTake {
            friend: HOME,
            video: false,
        }
    ));
    net.send(device, Msg::Tox(ToxEvent::CallConnected(HOME)));
    let call = net.peers[device].model.session.call.clone().unwrap();
    assert_eq!(call.friend, BOB);
    assert!(call.connected_at.is_some());

    // Then Bob ends the call.
    net.send(home, Msg::Tox(ToxEvent::CallEnded(BOB)));
    assert!(net.peers[device].model.session.call.is_none());
    assert_eq!(last(&net, device).as_deref(), Some("Call, 0:00"));
}

#[test]
fn a_linked_device_hangs_up_through_the_home() {
    let (mut net, home, device) = linked();
    net.act(device, |model| calls::take(model, BOB, false));
    net.act(device, |model| calls::hang_up(model, BOB));
    assert!(did(&mut net, device, ToxAction::CallHangUp(HOME)));
    assert!(did(&mut net, home, ToxAction::CallHangUp(BOB)));
}

#[test]
fn a_linked_device_hangs_up_on_calls_that_it_didnt_take() {
    let (mut net, _, device) = linked();
    ringing(&mut net, device, HOME);
    assert!(did(&mut net, device, ToxAction::CallHangUp(HOME)));
}

#[test]
fn a_linked_device_films_through_the_home() {
    let (mut net, home, device) = linked();
    net.act(device, |model| calls::take(model, BOB, true));
    assert!(did(
        &mut net,
        home,
        ToxAction::CallConnect {
            friend: BOB,
            device: DEVICE,
            video: true,
        }
    ));
    ringing(&mut net, device, HOME);
    assert!(did(
        &mut net,
        device,
        ToxAction::CallTake {
            friend: HOME,
            video: true,
        }
    ));
    net.act(device, |model| calls::film(model, false));
    assert!(did(&mut net, device, ToxAction::CallCamera(false)));
}

#[test]
fn a_linked_device_calls_only_through_an_online_home() {
    let (mut net, home, device) = linked();
    net.disconnect(home, device);
    net.settle();
    assert!(!calls::can_call(&net.peers[device].model, &BOB));
    net.act(device, |model| calls::take(model, BOB, false));
    assert!(net.peers[device].model.session.call.is_none());
}

#[test]
fn a_home_takes_one_call_at_a_time() {
    let (mut net, home) = home_with_bob();
    assert!(calls::can_call(&net.peers[home].model, &BOB));
    ringing(&mut net, home, BOB);
    assert!(!calls::can_call(&net.peers[home].model, &BOB));
}
