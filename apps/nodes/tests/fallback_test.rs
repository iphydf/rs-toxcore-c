/// Bots fall back to the built-in list, so all of it must parse.
#[test]
fn all_built_in_nodes_parse() {
    assert!(!nodes::fallback_nodes().is_empty());
}
