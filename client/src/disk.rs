use std::path::Path;

/// The file system for the model. The model must not touch the file system
/// itself, so that tests can pass in a fake one.
pub trait Disk: Send + Sync + std::fmt::Debug {
    /// Returns `(name, is_dir)` entries in `dir`.
    fn list(&self, dir: &Path) -> Vec<(String, bool)>;
    /// The size of the file at `path`, or None if it can't be read.
    fn size(&self, path: &Path) -> Option<u64>;
}

#[derive(Debug)]
pub struct RealDisk;

impl Disk for RealDisk {
    fn list(&self, dir: &Path) -> Vec<(String, bool)> {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| {
                let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
                (entry.file_name().to_string_lossy().into_owned(), is_dir)
            })
            .collect()
    }

    fn size(&self, path: &Path) -> Option<u64> {
        std::fs::metadata(path).ok().map(|m| m.len())
    }
}
