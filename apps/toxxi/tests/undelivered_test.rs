use tox_client::model::WindowId;
use tox_client::msg::{Cmd, ToxAction, ToxEvent};
use toxcore::tox::{Connection, FriendMessageId};
use toxcore::types::PublicKey;
use toxxi::model::{Model, Windows};
use toxxi::msg::Msg;
use toxxi::update::{handle_enter, update};
use toxxi_testing::{add_test_friend, create_test_model};

const A: PublicKey = PublicKey([1; 32]);

fn sent_to_a(cmds: &[Cmd]) -> Vec<Vec<u8>> {
    cmds.iter()
        .filter_map(|cmd| match cmd {
            Cmd::Tox(ToxAction::SendMessage(pk, _, bytes, _)) if *pk == A => Some(bytes.clone()),
            _ => None,
        })
        .collect()
}

/// Returns a model with a friend online and a "hi" message that Tox took
/// without a receipt yet.
fn hi_without_receipt() -> Model {
    let mut model = create_test_model();
    add_test_friend(&mut model, A);
    let a = model
        .ui
        .window_ids
        .iter()
        .position(|w| *w == WindowId::Friend(A))
        .unwrap();
    model.set_active_window(a);
    let cmds = handle_enter(&mut model, "hi");
    let Some(Cmd::Tox(ToxAction::SendMessage(_, _, _, internal_id))) = cmds
        .iter()
        .find(|cmd| matches!(cmd, Cmd::Tox(ToxAction::SendMessage(..))))
    else {
        panic!("hi wasn't sent: {cmds:?}");
    };
    update(
        &mut model,
        Msg::Tox(ToxEvent::MessageSent(A, FriendMessageId(1), *internal_id)),
    );
    model
}

fn status(model: &mut Model, connection: Connection) -> Vec<Cmd> {
    update(model, Msg::Tox(ToxEvent::FriendStatus(A, connection)))
}

/// Checks that we send messages without a receipt again once the friend is back
/// online. Tox forgets them when the friend goes offline.
#[test]
fn a_message_without_a_receipt_goes_again_when_the_friend_is_back() {
    let mut model = hi_without_receipt();

    let offline = status(&mut model, Connection::None);
    assert!(sent_to_a(&offline).is_empty());
    let back = status(&mut model, Connection::Tcp);
    assert_eq!(sent_to_a(&back), vec![b"hi".to_vec()]);
}

#[test]
fn a_friend_changing_how_they_connect_gets_nothing_again() {
    let mut model = hi_without_receipt();

    let udp = status(&mut model, Connection::Udp);
    assert!(sent_to_a(&udp).is_empty());
}

/// Checks that a message from before a restart doesn't go again. It may well
/// have arrived without a receipt, and sending it again would give friends old
/// history.
#[test]
fn a_message_from_before_a_restart_doesnt_go_again() {
    let mut model = hi_without_receipt();
    update(&mut model, Msg::Tox(ToxEvent::Started));

    let back = status(&mut model, Connection::Tcp);
    assert!(sent_to_a(&back).is_empty());
}
