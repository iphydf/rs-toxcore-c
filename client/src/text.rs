//! Decoding of peer text. Tox carries text as bytes, and all of toxxi decodes
//! it with this module.

pub fn of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
