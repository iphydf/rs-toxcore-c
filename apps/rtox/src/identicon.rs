//! Key pictures for chats without an avatar. Every client with this
//! algorithm draws identical pictures for a key.

use blinc_core::Color;
use sha2::{Digest, Sha256};

/// The number of rows of blocks, and of columns.
pub const ROWS: usize = 5;

/// Number of columns up to the middle column. The other columns are mirrored.
const HALF: usize = ROWS.div_ceil(2);

const COLOURS: usize = 2;

/// The number of hash bytes that make one hue.
const HUE_BYTES: usize = 6;

const SATURATION: f32 = 0.5;

/// A grid of blocks in two colours.
#[derive(Debug, Clone, PartialEq)]
pub struct Identicon {
    /// Block colours in row and column order.
    pub blocks: [[usize; ROWS]; ROWS],
    pub colours: [Color; COLOURS],
}

impl Identicon {
    /// Returns the picture of `key`.
    pub fn of(key: &[u8]) -> Self {
        let mut hash = Sha256::digest(key).to_vec();
        // We take the hues from the end of the hash and the blocks from the rest.
        let colours = std::array::from_fn(|colour| {
            let part = hash.split_off(hash.len() - HUE_BYTES);
            let value = part.iter().fold(0u64, |n, &byte| n << 8 | u64::from(byte));
            let hue = value as f32 / ((1u64 << (8 * HUE_BYTES)) - 1) as f32 * 360.0;
            hsl(hue, SATURATION, colour as f32 / COLOURS as f32 + 0.3)
        });
        let blocks = std::array::from_fn(|row| {
            std::array::from_fn(|col| {
                let half = (col * 2).abs_diff(ROWS - 1) / 2;
                usize::from(hash[(row * HALF + half) % hash.len()]) % COLOURS
            })
        });
        Self { blocks, colours }
    }
}

/// Returns the colour with `hue` in degrees, and `saturation` and `lightness`
/// from 0 to 1.
pub fn hsl(hue: f32, saturation: f32, lightness: f32) -> Color {
    let chroma = (1.0 - (2.0 * lightness - 1.0).abs()) * saturation;
    let part = |n: f32| {
        let k = (n + hue / 30.0) % 12.0;
        lightness - chroma / 2.0 * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)
    };
    Color::rgb(part(0.0), part(8.0), part(4.0))
}
