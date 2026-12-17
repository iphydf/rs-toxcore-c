use rtox::identicon::Identicon;
use tox_client::utils::parse_hex;

fn hex(colour: blinc_core::Color) -> String {
    let byte = |c: f32| (c * 255.0).round() as u8;
    format!(
        "{:02x}{:02x}{:02x}",
        byte(colour.r),
        byte(colour.g),
        byte(colour.b)
    )
}

/// Other clients draw this key the same way.
#[test]
fn a_key_has_the_picture_of_other_clients() {
    let key: [u8; 32] =
        parse_hex("7A114177E3934588EED87E6FE8B18AF7DC581C1FBB67F973EE5BF07B6EFABB72").unwrap();
    let identicon = Identicon::of(&key);
    assert_eq!(
        identicon.blocks,
        [
            [0, 0, 0, 0, 0],
            [1, 1, 0, 1, 1],
            [0, 0, 0, 0, 0],
            [0, 1, 1, 1, 0],
            [1, 0, 0, 0, 1],
        ]
    );
    assert_eq!(identicon.colours.map(hex), ["732650", "e6b3b9"]);
}
