use toxcore::types::PublicKey;
use toxxi::msg::{Cmd, ToxAction};
use toxxi::update::handle_command;
use toxxi_testing::create_test_model;

/// A public key is enough to add a friend that has us already, like one we
/// deleted by mistake: no request can go to a key alone.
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
