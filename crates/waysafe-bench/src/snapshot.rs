//! The files of a repository at one commit, from GitHub's archive. The content sum is the
//! benchmark's own, so it proves that these are the files its authors looked at.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use indexmap::IndexMap;
use md5::{Digest, Md5};
use regex::bytes::Regex;
use uuid::Uuid;
use waysafe_core::finding::hex;
use waysafe_core::{Error, Result, TOOL_NAME, TOOL_VERSION, paths};
use zip::ZipArchive;

use crate::vloc::{Entry, Phase, is_code_file, is_test_file};

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(90);
/// The benchmark's largest repositories unpack to about 1 GB.
const MAX_UNPACKED: u64 = 4 << 30;

#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub md5_verified: bool,
    pub computed_md5: String,
    pub skipped_symlinks: u64,
    pub code_files: u64,
    pub largest_code_file: Option<String>,
    pub missing_ground_truth: Vec<String>,
}

pub struct Snapshot {
    /// Removed when this is dropped.
    pub folder: tempfile::TempDir,
    pub facts: Facts,
}

/// Downloads the archive unless it is in the cache.
pub async fn download(entry: &Entry, phase: Phase, cache: &Path) -> Result<PathBuf> {
    let (commit, name) = match phase {
        Phase::A => (&entry.vulnerable_commit_sha, "pre_push.zip"),
        Phase::B => (&entry.merge_commit_sha, "post_push.zip"),
    };
    // Both come from the benchmark's list and end up in a path and an address.
    let is_plain = |text: &str, more: &str| {
        !text.is_empty()
            && !text.contains("..")
            && text.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    if !is_plain(&entry.alpha_id, "-_.") || !is_plain(&entry.repo_full_name, "-_./") || !is_plain(commit, "")
    {
        return Err(Error::new(format!(
            "The benchmark entry {} has an unsafe name or commit.",
            entry.alpha_id
        )));
    }
    let path = cache.join(&entry.alpha_id).join(name);
    let is_whole = |path: &Path| {
        File::open(path).ok().and_then(|file| ZipArchive::new(file).ok()).is_some_and(|zip| !zip.is_empty())
    };
    if is_whole(&path) {
        return Ok(path);
    }
    let url = format!("https://github.com/{}/archive/{commit}.zip", entry.repo_full_name);
    let refused = |e: reqwest::Error| Error::new(format!("GitHub archive download failed for {url}: {e}"));
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(DOWNLOAD_TIMEOUT)
        .user_agent(format!("{TOOL_NAME}/{TOOL_VERSION}"))
        .build()
        .map_err(refused)?;
    let mut request = client.get(&url);
    if let Ok(token) = std::env::var("GITHUB_TOKEN")
        && !token.is_empty()
    {
        // Not passed on when GitHub redirects to its download server.
        request = request.bearer_auth(token);
    }
    let reply = request.send().await.map_err(refused)?;
    if !reply.status().is_success() {
        let status = reply.status().as_u16();
        return Err(Error::new(format!("GitHub archive download failed ({status}) for {url}")));
    }
    let bytes = reply.bytes().await.map_err(refused)?;
    let save = || {
        fs::create_dir_all(cache.join(&entry.alpha_id))?;
        let draft = path.with_extension(format!("zip.{}.tmp", Uuid::new_v4().simple()));
        fs::write(&draft, &bytes)?;
        fs::rename(&draft, &path)
    };
    save().map_err(|e| Error::new(format!("Cannot save {}: {e}", path.display())))?;
    Ok(path)
}

/// Unpacks an archive into a new private folder.
pub fn unpack(zip: &Path, entry: &Entry, phase: Phase, hide_tests: bool) -> Result<Snapshot> {
    let (commit, md5) = match phase {
        Phase::A => (&entry.vulnerable_commit_sha, &entry.vulnerable_content_md5),
        Phase::B => (&entry.merge_commit_sha, &entry.merge_content_md5),
    };
    let refused = |e: &dyn std::fmt::Display| Error::new(format!("Cannot unpack {}: {e}", zip.display()));
    let (files, skipped_symlinks) = read_files(zip, commit).map_err(|e| refused(&e))?;

    let mut sum = Md5::new();
    for (path, bytes) in &files {
        sum.update(path.as_bytes());
        sum.update(bytes);
    }
    let computed_md5 = hex(&sum.finalize());
    let code: Vec<_> = files.iter().filter(|(path, _)| is_code_file(path) && !is_test_file(path)).collect();
    // The first of the largest, in the order of their names.
    let largest = code.iter().rev().max_by_key(|(_, bytes)| bytes.len()).map(|(path, _)| (*path).clone());
    let truth: &[String] = if phase == Phase::A { &entry.ground_truth_files } else { &[] };
    let facts = Facts {
        md5_verified: !md5.is_empty() && computed_md5 == *md5,
        computed_md5,
        skipped_symlinks,
        code_files: code.len() as u64,
        largest_code_file: largest,
        missing_ground_truth: truth.iter().filter(|file| !files.contains_key(*file)).cloned().collect(),
    };

    let folder = tempfile::Builder::new()
        .prefix("waysafe-vloc-")
        .tempdir_in(paths::temp_dir())
        .map_err(|e| refused(&e))?;
    for (path, bytes) in files.iter().filter(|(path, _)| !(hide_tests && is_test_file(path))) {
        let target = folder.path().join(path);
        let write = || {
            fs::create_dir_all(target.parent().unwrap_or(&target))?;
            fs::write(&target, bytes)
        };
        write().map_err(|e: std::io::Error| refused(&e))?;
    }
    Ok(Snapshot { folder, facts })
}

/// All files by path, with links replaced by what they point to, and the number of links
/// that point to nothing in the archive.
fn read_files(zip: &Path, commit: &str) -> std::result::Result<(BTreeMap<String, Vec<u8>>, u64), String> {
    let mut archive =
        ZipArchive::new(File::open(zip).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut names = vec![];
    for at in 0..archive.len() {
        let entry = archive.by_index_raw(at).map_err(|e| e.to_string())?;
        let name = entry.name().map_err(|e| e.to_string())?.into_owned();
        if !name.ends_with('/') {
            names.push((at, name));
        }
    }
    let prefix = common_folder(&names, commit);
    let mut files = BTreeMap::new();
    let mut links = IndexMap::new();
    let mut total = 0;
    for (at, name) in names {
        let path = name.strip_prefix(&prefix).unwrap_or(&name);
        // An entry that would leave the folder is left out, the rest is used.
        if !is_safe(path) {
            continue;
        }
        let entry = archive.by_index(at).map_err(|e| e.to_string())?;
        let is_link = entry.unix_mode().is_some_and(|mode| mode & 0o170_000 == 0o120_000);
        let mut bytes = vec![];
        entry.take(MAX_UNPACKED - total + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        total += bytes.len() as u64;
        if total > MAX_UNPACKED {
            return Err(format!("it holds more than {MAX_UNPACKED} bytes"));
        }
        if is_link {
            links.insert(path.to_owned(), String::from_utf8_lossy(&bytes).trim().to_owned());
        } else {
            files.insert(path.to_owned(), fix_version(path, bytes));
        }
    }

    let mut skipped = 0;
    // In the order of the archive: a link can lead to one that was resolved before it.
    for (link, target) in &links {
        let first = normalise(&join(parent(link), target));
        let last = follow(&first, &links);
        match [last, first].into_iter().find(|path| is_safe(path) && files.contains_key(path)) {
            Some(target) => {
                let bytes = files[&target].clone();
                files.insert(link.clone(), bytes);
            }
            None => skipped += 1,
        }
    }
    Ok((files, skipped))
}

/// GitHub puts everything in `<name>-<commit>/`. Other common folders belong to the
/// repository.
fn common_folder(names: &[(usize, String)], commit: &str) -> String {
    let Some((first, _)) = names.first().and_then(|(_, name)| name.split_once('/')) else {
        return String::new();
    };
    let folder = format!("{first}/");
    let is_github = !commit.is_empty() && (first == commit || first.ends_with(&format!("-{commit}")));
    let is_common = names.iter().all(|(_, name)| name.starts_with(&folder));
    if is_github && is_common { folder } else { String::new() }
}

/// Whether the name stays in the folder. On Windows `\` also separates folders and `:` follows a
/// drive, so a name with one of them can lead anywhere.
fn is_safe(path: &str) -> bool {
    !path.starts_with('\\')
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && !(cfg!(windows) && path.contains(['\\', ':']))
}

/// GitHub writes the short commit into this file of Kubernetes with two digits more than
/// the benchmark's authors got.
fn fix_version(path: &str, bytes: Vec<u8>) -> Vec<u8> {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"("v0\.0\.0-master\+)([0-9a-f]{9,})(")"#).expect("a valid pattern"));
    if !path.ends_with("version/base.go") {
        return bytes;
    }
    let shorten = |found: &regex::bytes::Captures| {
        let hash = &found[2];
        let hash = if hash.len() == 40 { hash } else { &hash[..hash.len() - 2] };
        [&found[1], hash, &found[3]].concat()
    };
    VERSION.replace_all(&bytes, shorten).into_owned()
}

/// Follows links to links and links to folders, at most ten times.
fn follow(path: &str, links: &IndexMap<String, String>) -> String {
    let mut path = path.to_owned();
    for _ in 0..10 {
        if let Some(target) = links.get(&path) {
            path = normalise(&join(parent(&path), target));
            continue;
        }
        let folders = path.match_indices('/').map(|(at, _)| at);
        let Some(at) = folders.into_iter().find(|at| links.contains_key(&path[..*at])) else { break };
        let (link, rest) = (&path[..at], &path[at + 1..]);
        let folder = normalise(&join(parent(link), links[link].trim_end_matches('/')));
        path = join(&folder, rest);
    }
    path
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn join(folder: &str, path: &str) -> String {
    if path.starts_with('/') || folder.is_empty() {
        path.to_owned()
    } else if folder.ends_with('/') {
        format!("{folder}{path}")
    } else {
        format!("{folder}/{path}")
    }
}

/// Without `.`, `..` and empty parts, as far as possible.
fn normalise(path: &str) -> String {
    let mut parts: Vec<&str> = vec![];
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if path.starts_with('/') => {}
            part => parts.push(part),
        }
    }
    let root = if path.starts_with('/') { "/" } else { "" };
    let path = format!("{root}{}", parts.join("/"));
    if path.is_empty() { ".".to_owned() } else { path }
}
