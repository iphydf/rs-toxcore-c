use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend};
use toxxi::model::{InputMode, Model, UiMode};
use toxxi::msg::Msg;
use toxxi::ui::draw;
use toxxi::update::{handle_command, update};
use toxxi_testing::create_test_model;

#[test]
fn test_qr_command_and_visibility() {
    let mut model = create_test_model();

    assert!(model.ui.qr.is_none());

    handle_command(&mut model, "/qr");
    assert!(model.ui.qr.is_some());

    let backend = TestBackend::new(80, 20);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw(f, &mut model)).unwrap();

    let buffer = terminal.backend().buffer();

    let mut found_title = false;
    for y in 0..20 {
        let row: String = (0..80).map(|x| buffer[(x, y)].symbol()).collect();
        if row.contains("Tox ID QR Code") {
            found_title = true;
            break;
        }
    }
    assert!(
        found_title,
        "QR modal title should be visible in the terminal buffer"
    );
}

fn press(model: &mut Model, key: KeyCode) {
    let key = KeyEvent::new(key, KeyModifiers::NONE);
    update(model, Msg::Input(Event::Key(key)));
}

#[test]
fn test_typing_closes_the_qr_code_and_is_not_lost() {
    let mut model = create_test_model();

    handle_command(&mut model, "/qr");
    press(&mut model, KeyCode::Char('/'));
    press(&mut model, KeyCode::Char('m'));

    assert!(model.ui.qr.is_none());
    assert_eq!(model.ui.input_state.text, "/m");
}

#[test]
fn test_other_keys_only_close_the_qr_code() {
    let mut model = create_test_model();
    model.ui.input_mode = InputMode::MultiLine;

    for key in [KeyCode::Char(' '), KeyCode::Enter, KeyCode::Esc] {
        handle_command(&mut model, "/qr");
        press(&mut model, key);

        assert!(model.ui.qr.is_none());
        assert_eq!(model.ui.input_state.text, "");
        assert_eq!(model.ui.ui_mode, UiMode::Chat);
    }
}
