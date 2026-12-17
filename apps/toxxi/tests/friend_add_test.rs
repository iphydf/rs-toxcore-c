use tox_client::msg::{Cmd, ToxAction};
use toxcore::types::PublicKey;
use toxxi::update::handle_command;
use toxxi_testing::create_test_model;

/// Allow adding a friend by public key without sending a friend request.
/// This supports re-adding a peer after accidental deletion.
#[test]
fn a_public_key_adds_a_friend_without_a_request() {
    let mut model = create_test_model();
    let key = "02".repeat(32);
    let cmds = handle_command(&mut model, &format!("/friend add {key}"));
    assert_eq!(
        cmds,
        [Cmd::Tox(ToxAction::AcceptFriend(PublicKey([2; 32])))]
    );
}
