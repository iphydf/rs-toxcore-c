use tox_client::model::{InternalMessageId, MessageStatus, WindowId};
use tox_client::msg::{Cmd, IOAction, ToxEvent};
use tox_client::sync::event::{Content, Event};
use toxcore::tox::GroupNumber;
use toxcore::types::{GroupChatId, MessageType};
use toxxi::msg::Msg;
use toxxi::update::update;
use toxxi_testing::TestContext;

#[test]
fn test_group_message_sent_persistence() {
    let ctx = TestContext::new();
    let mut model = ctx.create_model();

    let group_number = GroupNumber(0);
    let chat_id = GroupChatId([1u8; 32]);
    let internal_id = InternalMessageId(123);

    model.session.group_numbers.insert(group_number, chat_id);
    model.ensure_group_window(chat_id);

    {
        let win_id = WindowId::Group(chat_id);
        let me = model.domain.self_public_key();
        let conv = model.domain.conversations.get_mut(&win_id).unwrap();
        conv.messages.push(tox_client::model::Message {
            internal_id,
            sender: "Me".to_string(),
            sender_pk: Some(me),
            is_self: true,
            content: tox_client::model::MessageContent::Text("Hello".to_string()),
            timestamp: chrono::Utc::now().with_timezone(&chrono::FixedOffset::east_opt(0).unwrap()),
            status: MessageStatus::Pending,
            message_type: MessageType::Normal,
            highlighted: false,
            privately: None,
        });
    }

    let msg = Msg::Tox(ToxEvent::GroupMessageSent(group_number, internal_id));
    let cmds = update(&mut model, msg);

    let win_id = WindowId::Group(chat_id);
    let conv = model.domain.conversations.get(&win_id).unwrap();
    assert_eq!(conv.messages[0].status, MessageStatus::Received);

    // The status change is persisted.
    assert!(
        cmds.iter().any(|cmd| matches!(cmd, Cmd::IO(IOAction::AppendEvents(records, _))
            if records.iter().any(|r| matches!(Event::decode(r), Ok(Event { content: Content::Sent { .. }, .. }))))),
        "Marking a group message as sent should persist the status update"
    );
}
