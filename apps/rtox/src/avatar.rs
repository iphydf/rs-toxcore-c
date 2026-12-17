//! Pictures for avatars.

use image::imageops::FilterType;
use std::path::{Path, PathBuf};
use tox_client::sync::avatars::MAX_SIZE;

/// The side of a new avatar in pixels.
const SIDE: u32 = 128;

/// Makes an avatar from the picture at `path` and writes it to `out` as PNG.
/// The middle square of the picture becomes the avatar, small enough for Tox.
pub fn shrink(path: &Path, out: &Path) -> Result<PathBuf, String> {
    let picture = image::open(path).map_err(|e| e.to_string())?;
    let side = picture.width().min(picture.height());
    let square = picture.crop_imm(
        (picture.width() - side) / 2,
        (picture.height() - side) / 2,
        side,
        side,
    );
    let mut length = SIDE;
    loop {
        let avatar = square.resize_exact(length, length, FilterType::Lanczos3);
        avatar.save(out).map_err(|e| e.to_string())?;
        let size = std::fs::metadata(out).map_err(|e| e.to_string())?.len();
        if size <= MAX_SIZE {
            return Ok(out.to_path_buf());
        }
        if length <= 16 {
            return Err("the picture is too large for an avatar".to_owned());
        }
        length /= 2;
    }
}
