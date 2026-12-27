//! Paths, inventory, manifest and drift.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::*;
use serde_json::{Value, json};
use waysafe_core::manifest::{Snapshot, read_snapshot};
use waysafe_core::{inventory, manifest, paths};

struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("waysafe-files-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
    fn put(&self, name: &str, body: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
    /// A stored value with `<root:work>` replaced by this folder.
    fn expected(&self, value: &Value) -> Value {
        let text = value.to_string().replace("<root:work>", self.0.to_str().unwrap());
        serde_json::from_str(&text).unwrap()
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn chmod(path: &str, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn check<T: Into<Value>>(result: waysafe_core::Result<T>, expected: &Value) {
    match result {
        Ok(value) => assert_eq!(value.into(), expected["ok"], "{expected}"),
        Err(e) => assert_eq!(e.to_string(), expected["error"], "{expected}"),
    }
}

#[test]
fn path_rules() {
    for case in list(&stored("files/path-guard.json")) {
        let p = case["path"].as_str().unwrap();
        assert_eq!(paths::is_remote_share(p), case["remote"], "{case}");
        assert_eq!(paths::is_special_device(p), case["device"], "{case}");
        assert_eq!(paths::has_windows_hazard(p), case["windows"], "{case}");
        let violation = paths::check_boundary(p).err().map(|e| e.to_string());
        assert_eq!(json!(violation), case["violation"], "{case}");
        check(paths::safe_child("/base/root", p), &case["child"]);
    }
}

#[test]
fn target_and_output_folders() {
    let work = Work::new("scope");
    work.put("tree/sub/a.js", "x");
    work.put("tree/a.js", "x");
    symlink(work.path("tree/sub"), work.path("tree/linkdir")).unwrap();
    let g = work.expected(&stored("files/scope.json"));
    for case in list(&g["targets"]) {
        let target = case["target"].as_str().unwrap();
        if target.is_empty() {
            assert_eq!(
                paths::validate_target("").unwrap(),
                std::env::current_dir().unwrap().to_str().unwrap()
            );
        } else {
            check(paths::validate_target(target), case);
        }
    }
    for case in list(&g["outputs"]) {
        check(paths::validate_output(&work.path("tree"), case["output"].as_str().unwrap()), case);
    }
}

/// A Mac takes names that differ only in case for the same file, so these would only write
/// into others.
fn can_be_there(name: &str) -> bool {
    !(cfg!(target_os = "macos") && ["b.js", "dockerfile", "Node_Modules/p/i.js"].contains(&name))
}

#[test]
fn inventory_manifest_and_drift() {
    let work = Work::new("tree");
    let mut g = work.expected(&stored("files/inventory.json"));
    if cfg!(target_os = "macos") {
        for part in ["inventory", "manifest"] {
            let files = g[part]["files"].as_array_mut().unwrap();
            files.retain(|f| can_be_there(f["relativePath"].as_str().unwrap()));
        }
        for part in ["/inventory/languages", "/languages"] {
            let counts = g.pointer_mut(part).unwrap();
            (counts["iac"], counts["javascript"]) = (json!(2), json!(21));
        }
    }
    let put = |name: &str, body: &[u8]| work.put(&format!("tree/{name}"), body);
    for name in list(&g["created"]).iter().map(|name| name.as_str().unwrap()).filter(|n| can_be_there(n)) {
        put(name, b"x\n");
    }
    put(".gitignore", b"git-ignored.js\n");
    put("limit-100.js", &[b'x'; 100]);
    put("over-101.js", &[b'x'; 101]);
    put("empty.js", b"");
    put("bom.js", "\u{feff}x\r\ny\rz\u{2028}w".as_bytes());
    put("bad-utf8.js", b"a\xff\nb");
    work.put("outside.js", "outside\n");
    symlink(work.path("outside.js"), work.path("tree/link.js")).unwrap();
    symlink(work.path("tree/sub"), work.path("tree/linkdir")).unwrap();
    symlink("nowhere.js", work.path("tree/broken.js")).unwrap();
    fs::hard_link(work.path("tree/a.js"), work.path("tree/hard.js")).unwrap();

    let found = inventory::build(&work.path("tree"), 100).unwrap();
    assert_eq!(json!(found).to_string(), g["inventory"].to_string());
    let mut built = manifest::build(&found).unwrap();
    assert_eq!(json!(built.languages()), g["languages"]);
    built.created_at = "<time>".into();
    assert_eq!(json!(built).to_string(), g["manifest"].to_string());

    let g = stored("files/drift.json");
    let snapshot = |name: &str| read_snapshot(built.files.iter().find(|f| f.relative_path == name).unwrap());
    let compare = |name: &str, key: &str| {
        let expected = &g["snapshots"][key];
        match snapshot(name) {
            Snapshot::Unchanged(lines) => assert_eq!(json!({ "status": "ok", "lines": lines }), *expected),
            Snapshot::Changed => assert_eq!(expected["status"], "changed"),
            Snapshot::Unreadable(_) => assert_eq!(expected["status"], "unreadable"),
        }
    };
    for name in ["a.js", "empty.js", "bom.js", "bad-utf8.js"] {
        compare(name, name);
    }
    put("a.js", b"changed\n");
    if can_be_there("b.js") {
        fs::remove_file(work.path("tree/b.js")).unwrap();
    }
    chmod(&work.path("tree/B.js"), 0o000);
    put("á.js", b"x\n");
    for name in ["a.js", "b.js", "B.js"].into_iter().filter(|n| can_be_there(n)) {
        compare(name, &format!("{name} later"));
    }
    let mut drift = g["drift"].clone();
    drift.as_array_mut().unwrap().retain(|name| can_be_there(name.as_str().unwrap()));
    assert_eq!(json!(built.drift()), drift);
}

#[test]
fn files_and_folders_without_permission() {
    let work = Work::new("closed");
    let g = work.expected(&stored("files/unreadable.json"));
    let build = |name: &str| manifest::build(&inventory::build(&work.path(name), 100).unwrap());
    work.put("unreadable/one.js", "x");
    work.put("unreadable/two.js", "x");
    chmod(&work.path("unreadable/one.js"), 0o000);
    let mut partly = build("unreadable").unwrap();
    partly.created_at = "<time>".into();
    assert_eq!(json!(partly), g["partly"]["ok"]);
    chmod(&work.path("unreadable/two.js"), 0o000);
    let message = build("unreadable").unwrap_err().to_string();
    assert!(message.starts_with("Run manifest could not hash any file: "), "{message}");
    fs::create_dir(work.path("none")).unwrap();
    assert!(build("none").unwrap().files.is_empty());

    work.put("closed/a.js", "x");
    fs::create_dir(work.path("closed/locked")).unwrap();
    chmod(&work.path("closed/locked"), 0o000);
    let partly = inventory::build(&work.path("closed"), 100);
    let refused = inventory::build(&work.path("closed/locked"), 100);
    chmod(&work.path("closed/locked"), 0o700);
    // A folder that cannot be read is named, and does not end the run.
    let partly = partly.unwrap();
    assert_eq!((partly.files.len(), partly.unreadable_folders), (1, Some(vec!["locked".to_owned()])));
    assert!(refused.unwrap_err().to_string().contains("/closed/locked: "));
}

/// The public sample targets are not in git, so this runs only where they were fetched.
#[test]
fn sample_targets() {
    for name in ["NodeGoat", "express", "flask"] {
        let folder = root().join(".work/datasets/targets").join(name);
        if !Path::new(&folder).is_dir() {
            eprintln!("skipped: no sample targets on this machine");
            return;
        }
        let folder = folder.canonicalize().unwrap();
        let found = inventory::build(folder.to_str().unwrap(), 2 * 1024 * 1024).unwrap();
        let g = stored(&format!("files/target-{name}.json"));
        assert_eq!(found.skipped_files, g["skippedFiles"], "{name}");
        assert_eq!(json!(found.languages).to_string(), g["languages"].to_string(), "{name}");
        let built = manifest::build(&found).unwrap();
        let files: Vec<Value> =
            built.files.iter().map(|f| json!([f.relative_path, f.language, f.size, f.sha256])).collect();
        assert_eq!(Value::Array(files), g["files"], "{name}");
    }
}
