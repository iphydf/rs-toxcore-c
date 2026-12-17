use tox_client::quote::{Part, parts, quoted, unquoted};

fn part(text: &str, quote: bool) -> Part {
    Part {
        text: text.to_owned(),
        quote,
    }
}

#[test]
fn quoted_lines_are_parts_of_their_own() {
    let reply = format!("{}\nYes", quoted("Coming?\nAt 8"));
    assert_eq!(reply, "> Coming?\n> At 8\nYes");
    assert_eq!(
        parts(&reply),
        [part("Coming?\nAt 8", true), part("Yes", false)]
    );
    assert_eq!(unquoted(&reply), "Yes");
}

#[test]
fn a_message_of_only_quotes_stays_whole() {
    assert_eq!(unquoted("> only this"), "> only this");
    assert_eq!(parts(">"), [part(">", false)]);
}
