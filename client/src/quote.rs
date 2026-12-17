//! Quoting in messages. A reply starts with the quoted lines, and "> " starts
//! each quoted line.

/// A run of lines of a message that are all quoted, or all not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    #[cfg_attr(tokstyle, tokstyle::bounded("at most as long as the message"))]
    pub text: String,
    pub quote: bool,
}

/// Returns `text` with "> " before each line.
pub fn quoted(text: &str) -> String {
    text.split('\n')
        .map(|line| format!("> {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Splits `text` into quoted and other parts. A message that is only empty
/// quotes is one part that isn't a quote.
pub fn parts(text: &str) -> Vec<Part> {
    let mut parts: Vec<Part> = Vec::new();
    for line in text.split('\n') {
        let quote = line.starts_with("> ") || line == ">";
        let shown = if quote {
            line.strip_prefix("> ").unwrap_or("")
        } else {
            line
        };
        match parts.last_mut() {
            Some(last) if last.quote == quote => {
                last.text.push('\n');
                last.text.push_str(shown);
            }
            _ => parts.push(Part {
                text: shown.to_owned(),
                quote,
            }),
        }
    }
    if parts
        .iter()
        .all(|part| part.quote && part.text.trim().is_empty())
    {
        return vec![Part {
            text: text.to_owned(),
            quote: false,
        }];
    }
    parts
}

/// Returns `text` without quoted lines, e.g. for the chat list. A message with
/// nothing but quotes stays whole.
pub fn unquoted(text: &str) -> String {
    let own: Vec<String> = parts(text)
        .into_iter()
        .filter(|part| !part.quote)
        .map(|part| part.text)
        .collect();
    if own.is_empty() {
        text.to_owned()
    } else {
        own.join("\n")
    }
}
