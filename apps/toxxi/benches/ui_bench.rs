use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use ratatui::{Terminal, backend::TestBackend};
use std::hint::black_box;
use tox_client::config::Config;
use tox_client::model::{
    DomainState, FriendInfo, InternalMessageId, Message, MessageContent, MessageStatus, WindowId,
};
use toxcore::tox::{Address, UserStatus};
use toxcore::types::{MessageType, PublicKey};
use toxxi::model::{Model, UiState, Windows};
use toxxi::ui;

fn setup_model(msg_count: usize, friend_count: usize) -> Model {
    let mut domain = DomainState::new(
        Address([0; 38]),
        "Self".into(),
        "Status".into(),
        UserStatus::None,
    );

    // Populate Friends
    for i in 0..friend_count {
        let mut pk_bytes = [0u8; 32];
        let bytes = (i as u32).to_le_bytes();
        pk_bytes[0] = bytes[0];
        pk_bytes[1] = bytes[1];
        pk_bytes[2] = bytes[2];
        pk_bytes[3] = bytes[3];
        let pk = PublicKey(pk_bytes);

        domain.friends.insert(
            pk,
            FriendInfo {
                name: format!("Friend {}", i),
                public_key: Some(pk),
                status_message: "Status".into(),
                connection: toxcore::tox::Connection::None,
                is_typing: false,
                last_online: None,
            },
        );
    }

    let mut model = Model::new(domain, Config::default(), Config::default(), UiState::new());

    // Populate session for Friend 0
    let pk0_bytes = [0u8; 32]; // 0 -> all zeros
    let pk0 = PublicKey(pk0_bytes);

    // Populate Messages for Friend 0
    model.ensure_friend_window(pk0);
    let wid = WindowId::Friend(pk0);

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

    model
}

fn bench_draw_messages(c: &mut Criterion) {
    let mut group = c.benchmark_group("ui_draw_scaling");
    group.sample_size(10);

    let friend_count = 100;
    let message_counts = [100, 1_000, 5_000, 10_000, 20_000, 200_000];

    for &count in &message_counts {
        group.bench_with_input(BenchmarkId::from_parameter(count), &count, |b, &c| {
            let mut model = setup_model(c, friend_count);
            let backend = TestBackend::new(100, 50);
            let mut terminal = Terminal::new(backend).unwrap();

            // Draw once to warm up the caches.
            terminal.draw(|f| ui::draw(f, &mut model)).unwrap();

            b.iter(|| {
                terminal
                    .draw(|f| {
                        ui::draw(f, black_box(&mut model));
                    })
                    .unwrap();
            })
        });
    }

    group.finish();

    let mut group = c.benchmark_group("ui_draw_scrolled_top");
    group.sample_size(10);

    for &count in &message_counts {
        group.bench_with_input(BenchmarkId::from_parameter(count), &count, |b, &c| {
            let mut model = setup_model(c, friend_count);
            let backend = TestBackend::new(100, 50);
            let mut terminal = Terminal::new(backend).unwrap();

            // Warm up cache
            terminal.draw(|f| ui::draw(f, &mut model)).unwrap();

            // Scroll to top (earliest messages)
            model.scroll_top();

            b.iter(|| {
                terminal
                    .draw(|f| {
                        ui::draw(f, black_box(&mut model));
                    })
                    .unwrap();
            })
        });
    }

    group.finish();
}

criterion_group!(benches, bench_draw_messages);
criterion_main!(benches);
