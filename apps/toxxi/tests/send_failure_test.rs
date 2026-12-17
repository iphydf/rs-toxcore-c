use std::time::{Duration, Instant};
use tox_client::model::{MessageStatus, WindowId};
use toxcore::types::{GroupChatId, PublicKey};
use toxxi_testing::tester::{TestClient, find_free_ports};

/// A chat that's still open after its friend is gone, e.g. after a device deleted
/// the friend.
#[tokio::test]
async fn test_message_to_a_friend_who_is_gone_fails() {
    let ports = find_free_ports(1);
    let mut client = TestClient::new(0, ports[0], Instant::now());
    let gone = WindowId::Friend(PublicKey([7u8; 32]));
    client.model.ensure_window(gone);
    client.set_active_window_by_id(gone);

    client.cmd("hello").await;
    let status = |client: &TestClient| {
        client.model.domain.conversations[&gone]
            .messages
            .last()
            .map(|msg| msg.status)
    };
    let start = Instant::now();
    while status(&client) != Some(MessageStatus::Failed) && start.elapsed() < Duration::from_secs(5)
    {
        client.step().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status(&client), Some(MessageStatus::Failed));
}

/// A group chat that's open after Tox lost the group, as after a kick. We may
/// join the group again. Until then, the message waits.
#[tokio::test]
async fn test_message_to_a_group_that_is_gone_waits() {
    let ports = find_free_ports(1);
    let mut client = TestClient::new(0, ports[0], Instant::now());
    let gone = WindowId::Group(GroupChatId([7u8; 32]));
    client.model.ensure_window(gone);
    client.set_active_window_by_id(gone);

    client.cmd("hello").await;
    let status = |client: &TestClient| {
        client.model.domain.conversations[&gone]
            .messages
            .last()
            .map(|msg| msg.status)
    };
    let start = Instant::now();
    while status(&client) != Some(MessageStatus::Failed) && start.elapsed() < Duration::from_secs(2)
    {
        client.step().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status(&client), Some(MessageStatus::Pending));
}
