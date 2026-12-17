use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use tox_client::model::{FriendInfo, WindowId};
use tox_client::msg::ToxEvent;
use tox_client::sync::calls;
use tox_client::sync::event::GraphId;
use tox_client::view::View;
use toxcore::tox::Connection;
use toxcore::types::{FileControl, FileId, FileKind, MessageType, PublicKey};
use toxxi::msg::Msg;
use toxxi_testing::network::{Network, model};

const HOME: PublicKey = PublicKey([1u8; 32]);
const PHONE: PublicKey = PublicKey([2u8; 32]);
const BOB: PublicKey = PublicKey([3u8; 32]);

/// Create a home with a linked phone. Bob is a friend of the account.
fn home_and_phone() -> (Network, usize, usize) {
    let mut net = Network::default();
    let home = net.add(model("Home", HOME));
    let friends = &mut net.peers[home].model.domain.friends;
    friends.insert(BOB, FriendInfo::new(BOB, Connection::Udp));
    let phone = net.add(model("Phone", PHONE));
    net.enter(home, "/device pair");
    let link = net.peers[home].model.ui.qr.take().expect("no pairing link");
    net.enter(phone, &format!("/link {link}"));
    net.tick();
    (net, home, phone)
}

/// Return the rank of the last read event in the chat with Bob. Both peers know
/// the same one after a tick.
fn read_up_to(net: &Network, peer: usize) -> Option<u64> {
    let read_marks = &net.peers[peer].model.session.read_marks;
    let (rank, _) = read_marks.get(&GraphId::friend(&HOME, &BOB))?;
    Some(*rank)
}

fn unread(net: &Network, peer: usize) -> usize {
    net.peers[peer].model.ui.unread_count(WindowId::Friend(BOB))
}

/// Press Alt+1 to open the chat with Bob.
fn open_chat(net: &mut Network, peer: usize) {
    let key = KeyEvent::new(KeyCode::Char('1'), KeyModifiers::ALT);
    net.send(peer, Msg::Input(Event::Key(key)));
    net.tick();
}

fn receive_text(net: &mut Network, home: usize) {
    let hi = ToxEvent::Message(BOB, MessageType::Normal, b"hi".to_vec());
    net.send(home, Msg::Tox(hi));
    net.tick();
}

fn receive_file(net: &mut Network, home: usize, id: u8) {
    let name = "cat.png".to_owned();
    let offer = ToxEvent::FileRecv(BOB, FileId([id; 32]), FileKind::DATA, 1000, name);
    net.send(home, Msg::Tox(offer));
    net.tick();
}

fn ring(net: &mut Network, home: usize) {
    let video = false;
    net.send(home, Msg::Tox(ToxEvent::CallRinging { friend: BOB, video }));
}

#[test]
fn a_file_is_unread_until_someone_looks() {
    let (mut net, home, phone) = home_and_phone();
    receive_file(&mut net, home, 1);
    assert_eq!(read_up_to(&net, phone), None);
    assert_eq!(unread(&net, home), 1);

    open_chat(&mut net, home);
    assert_eq!(read_up_to(&net, phone), Some(0));
    assert_eq!(unread(&net, home), 0);

    // The chat is on screen, but we don't press any key.
    receive_file(&mut net, home, 2);
    assert_eq!(read_up_to(&net, phone), Some(0));
    open_chat(&mut net, home);
    assert_eq!(read_up_to(&net, phone), Some(1));
}

#[test]
fn a_missed_call_is_unread_until_someone_looks() {
    let (mut net, home, phone) = home_and_phone();
    ring(&mut net, home);
    net.tick();
    assert_eq!(read_up_to(&net, phone), None);

    net.send(home, Msg::Tox(ToxEvent::CallEnded(BOB)));
    net.tick();
    assert_eq!(read_up_to(&net, phone), None);
    assert_eq!([home, phone].map(|peer| unread(&net, peer)), [1, 1]);

    open_chat(&mut net, home);
    assert_eq!(read_up_to(&net, phone), Some(1));
}

#[test]
fn a_call_that_someone_answers_or_declines_isnt_unread() {
    let (mut net, home, phone) = home_and_phone();
    ring(&mut net, home);
    net.act(phone, |model| calls::take(model, BOB, false));
    net.send(home, Msg::Tox(ToxEvent::CallConnected(BOB)));
    net.send(home, Msg::Tox(ToxEvent::CallEnded(BOB)));
    net.tick();
    assert_eq!([home, phone].map(|peer| unread(&net, peer)), [0, 0]);

    ring(&mut net, home);
    net.act(phone, |model| calls::hang_up(model, BOB));
    net.tick();
    assert_eq!([home, phone].map(|peer| unread(&net, peer)), [0, 0]);
}

#[test]
fn a_chat_on_the_screen_of_a_linked_toxxi_is_unread_until_someone_looks() {
    let (mut net, home, phone) = home_and_phone();
    open_chat(&mut net, phone);
    receive_text(&mut net, home);
    assert_eq!(read_up_to(&net, home), None);

    open_chat(&mut net, phone);
    assert_eq!(read_up_to(&net, home), Some(0));
}

#[test]
fn a_chat_that_the_home_reads_isnt_unread_on_the_phone() {
    let (mut net, home, phone) = home_and_phone();
    receive_text(&mut net, home);
    assert_eq!([home, phone].map(|peer| unread(&net, peer)), [1, 1]);

    open_chat(&mut net, home);
    assert_eq!([home, phone].map(|peer| unread(&net, peer)), [0, 0]);
}

#[test]
fn a_file_that_ended_before_the_phone_read_it_isnt_unread() {
    let (mut net, home, phone) = home_and_phone();
    receive_file(&mut net, home, 1);

    net.disconnect(home, phone);
    let cancel = ToxEvent::FileRecvControl(BOB, FileId([1; 32]), FileControl::Cancel);
    net.send(home, Msg::Tox(cancel));
    open_chat(&mut net, phone);
    assert_eq!(unread(&net, home), 1);

    net.connect(home, phone);
    net.tick();
    assert_eq!(unread(&net, home), 0);
}

#[test]
fn only_the_messages_after_the_read_ones_are_unread() {
    let (mut net, home, phone) = home_and_phone();
    receive_text(&mut net, home);

    net.disconnect(home, phone);
    receive_text(&mut net, home);
    open_chat(&mut net, phone);
    assert_eq!(unread(&net, home), 2);

    net.connect(home, phone);
    net.tick();
    assert_eq!(unread(&net, home), 1);
}
