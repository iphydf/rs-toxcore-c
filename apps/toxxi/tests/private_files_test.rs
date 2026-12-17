#![cfg(unix)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;
use tox_client::utils::{private_dir, write_atomically};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Only the owner can read savedata.tox, because it has the secret key. This
/// must also hold after replacing an old 0644 file.
#[test]
fn saved_files_are_ours_only() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("savedata.tox");
    write_atomically(&path, b"new").unwrap();
    assert_eq!(mode(&path), 0o600);

    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    write_atomically(&path, b"again").unwrap();
    assert_eq!(mode(&path), 0o600);
}

/// Restrict profile directory permissions to the owner (0700) because chat
/// history lives there. Older versions used 0750.
#[test]
fn the_profile_directory_is_ours_only() {
    let dir = TempDir::new().unwrap();
    let profile = dir.path().join("share/toxxi");
    private_dir(&profile).unwrap();
    assert_eq!(mode(&profile), 0o700);

    fs::set_permissions(&profile, Permissions::from_mode(0o750)).unwrap();
    private_dir(&profile).unwrap();
    assert_eq!(mode(&profile), 0o700);
}
