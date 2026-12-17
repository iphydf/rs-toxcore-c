use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use ratatui::{Terminal, backend::TestBackend};
use tox_client::config::Config;
use tox_client::model::{
    DomainState, FriendInfo, InternalMessageId, Message, MessageContent, MessageStatus, WindowId,
};
use toxcore::tox::{Address, UserStatus};
use toxcore::types::{MessageType, PublicKey};
use toxxi::model::{Model, UiState, Windows};
use toxxi::ui;

fn setup_model(msg_count: usize) -> (Model, PublicKey) {
    let mut domain = DomainState::new(
        Address([0; 38]),
        "Self".into(),
        "Status".into(),
        UserStatus::None,
    );

    let pk = PublicKey([0; 32]);
    domain.friends.insert(
        pk,
        FriendInfo {
            name: "Friend 0".into(),
            public_key: Some(pk),
            status_message: "Status".into(),
            connection: toxcore::tox::Connection::None,
            is_typing: false,
            last_online: None,
        },
    );

    let mut model = Model::new(domain, Config::default(), Config::default(), UiState::new());

    model.ensure_friend_window(pk);
    let wid = WindowId::Friend(pk);

    if let Some(conv) = model.domain.conversations.get_mut(&wid) {
        for i in 0..msg_count {
            conv.messages.push(Message {
                internal_id: InternalMessageId(i),
                sender: if i % 2 == 0 {
                    "Self".into()
                } else {
                    "Friend".into()
                },
                sender_pk: None,
                is_self: i % 2 == 0,
                content: MessageContent::Text(format!("Message content {}", i)),
                timestamp: chrono::Local::now().fixed_offset(),
                status: MessageStatus::Received,
                message_type: MessageType::Normal,
                highlighted: false,
                privately: None,
            });
        }
    }

    model.set_active_window(model.ui.window_ids.iter().position(|&w| w == wid).unwrap());

    (model, pk)
}

fn bench_message_send_rebuild(c: &mut Criterion) {
    let mut group = c.benchmark_group("message_send_rebuild");
    group.sample_size(10);

    // We test with increasingly large histories to show the O(N) scaling
    let message_counts = [100, 1_000, 5_000, 10_000];

    for &count in &message_counts {
        group.bench_with_input(BenchmarkId::from_parameter(count), &count, |b, &c| {
            // We use iter_batched to ensure each iteration starts with a clean state
            // (N messages, valid layout before the new message invalidates it)
            // Note: Creating 10k messages in setup is slow, but excluded from measurement.
            b.iter_batched(
                || {
                    let (mut model, pk) = setup_model(c);
                    let backend = TestBackend::new(100, 50);
                    let mut terminal = Terminal::new(backend).unwrap();
                    // Warm up cache so we measure incremental update
                    terminal.draw(|f| ui::draw(f, &mut model)).unwrap();
                    (model, pk, terminal)
                },
                |(mut model, pk, mut terminal)| {
                    // 1. Add a message. This calls `View::changed` (which now preserves layout)
                    model.add_friend_message(
                        pk,
                        MessageType::Normal,
                        "New message triggering re-layout".into(),
                    );

                    // 2. Draw. This triggers draw_messages -> layout.update()
                    // Should be O(1) now.
                    terminal.draw(|f| ui::draw(f, &mut model)).unwrap();
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_message_send_rebuild);
criterion_main!(benches);
