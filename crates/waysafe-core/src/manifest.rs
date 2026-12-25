//! The files of a run with their hashes. Evidence is checked against this snapshot, so
//! a file that changes during the run cannot support a finding.

use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use indexmap::IndexMap;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::finding::hex;
use crate::inventory::count_languages;
use crate::types::{Extra, Inventory, ManifestFile, RunManifest};
use crate::util::text::{cmp_utf16, decode_utf8, split_lines};
use crate::util::time;

pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::new(format!("{e}, open '{path}'")))
}

/// Runs `work` on every item with a few threads and keeps the order.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8)).min(items.len());
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some((i, item)) = {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    items.get(i).map(|item| (i, item))
                } {
                    let result = work(item);
                    done.lock().expect("no thread panics while holding this").push((i, result));
                }
            });
        }
    });
    let mut done = done.into_inner().expect("a panic would have ended the scope");
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, result)| result).collect()
}

/// A file that cannot be read keeps an empty hash. The run fails only if none can be.
pub fn build(inventory: &Inventory) -> Result<RunManifest> {
    let created_at = time::now_iso();
    let hashes = in_parallel(&inventory.files, |f| read(&f.absolute_path).map(|bytes| sha256(&bytes)));
    if let Some(Err(first)) = hashes.first()
        && hashes.iter().all(Result::is_err)
    {
        return Err(Error::new(format!("Run manifest could not hash any file: {first}")));
    }
    let files = inventory
        .files
        .iter()
        .zip(hashes)
        .map(|(f, hash)| ManifestFile {
            relative_path: f.relative_path.clone(),
            absolute_path: f.absolute_path.clone(),
            language: f.language.clone(),
            extension: f.extension.clone(),
            size: f.size,
            sha256: hash.unwrap_or_default(),
            extra: Extra::new(),
        })
        .collect();
    Ok(RunManifest { root: inventory.root.clone(), created_at, files, extra: Extra::new() })
}

impl RunManifest {
    pub fn languages(&self) -> IndexMap<String, u64> {
        count_languages(self.files.iter().map(|f| f.language.as_str()))
    }

    /// Files whose content is no longer what was hashed, whether a finding cites them or not.
    pub fn drift(&self) -> Vec<String> {
        let changed = in_parallel(&self.files, |f| {
            read(&f.absolute_path).map_or(true, |bytes| sha256(&bytes) != f.sha256)
        });
        let mut drifted: Vec<String> = self
            .files
            .iter()
            .zip(changed)
            .filter(|(_, changed)| *changed)
            .map(|(f, _)| f.relative_path.clone())
            .collect();
        drifted.sort_by(|a, b| cmp_utf16(a, b));
        drifted
    }
}

/// One file as it is now, compared with the manifest.
#[derive(Debug, Clone, PartialEq)]
pub enum Snapshot {
    Unchanged(Vec<String>),
    Changed,
    Unreadable(Error),
}

pub fn read_snapshot(file: &ManifestFile) -> Snapshot {
    match read(&file.absolute_path) {
        Err(e) => Snapshot::Unreadable(e),
        Ok(bytes) if sha256(&bytes) != file.sha256 => Snapshot::Changed,
        Ok(bytes) => {
            Snapshot::Unchanged(split_lines(&decode_utf8(&bytes)).into_iter().map(str::to_owned).collect())
        }
    }
}

/// Reads each cited file at most once.
pub struct SnapshotCache<'a> {
    files: HashMap<&'a str, &'a ManifestFile>,
    read: HashMap<&'a str, Snapshot>,
}

impl<'a> SnapshotCache<'a> {
    pub fn new(manifest: &'a RunManifest) -> Self {
        let files = manifest.files.iter().map(|f| (f.relative_path.as_str(), f)).collect();
        Self { files, read: HashMap::new() }
    }

    /// `None` for a path outside the manifest.
    pub fn get(&mut self, relative_path: &str) -> Option<&Snapshot> {
        let file = *self.files.get(relative_path)?;
        Some(self.read.entry(&file.relative_path).or_insert_with(|| read_snapshot(file)))
    }
}
