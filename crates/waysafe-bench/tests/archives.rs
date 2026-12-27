//! What archives unpack to, and what is refused.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use waysafe_bench::snapshot::unpack;
use waysafe_bench::vloc::{Entry, Phase};
use waysafe_core::manifest::sha256;

fn stored() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/expected/scores/archives.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn decode_base64(text: &str) -> Vec<u8> {
    let value = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let mut out = vec![];
    for group in text.as_bytes().chunks(4) {
        let digits: Vec<u32> = group.iter().filter(|b| **b != b'=').map(|b| u32::from(value(*b))).collect();
        let bits = digits.iter().fold(0, |all, d| all << 6 | d) << (6 * (4 - digits.len()));
        out.extend(&bits.to_be_bytes()[1..digits.len()]);
    }
    out
}

fn tree(folder: &Path) -> Vec<(String, String)> {
    let mut files = vec![];
    let mut folders = vec![PathBuf::from(folder)];
    while let Some(next) = folders.pop() {
        for entry in fs::read_dir(next).unwrap().map(|e| e.unwrap().path()) {
            if entry.is_dir() {
                folders.push(entry);
            } else {
                let name = waysafe_core::paths::text(entry.strip_prefix(folder).unwrap()).unwrap();
                files.push((name, sha256(&fs::read(&entry).unwrap())[..16].to_owned()));
            }
        }
    }
    files.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    files
}

#[test]
fn archives() {
    let stored = stored();
    let work = tempfile::tempdir().unwrap();
    let zip = work.path().join("a.zip");
    let mut entry = Entry {
        vulnerable_commit_sha: stored["commit"].as_str().unwrap().to_owned(),
        ground_truth_files: serde_json::from_value(stored["groundTruthFiles"].clone()).unwrap(),
        ..Entry::default()
    };
    for case in stored["archives"].as_array().unwrap() {
        fs::write(&zip, decode_base64(case["zip"].as_str().unwrap())).unwrap();
        for (key, hide_tests) in [("all", false), ("hidden", true)] {
            let expected = &case[key];
            if expected.get("skipped").is_some() {
                continue;
            }
            entry.vulnerable_content_md5 = String::new();
            let snapshot = unpack(&zip, &entry, Phase::A, hide_tests).unwrap();
            let f = &snapshot.facts;
            assert!(!f.md5_verified);
            let mut got = json!({
                "md5Verified": f.md5_verified, "computedMd5": f.computed_md5, "skippedSymlinks": f.skipped_symlinks,
                "nonTestCodeFileCount": f.code_files, "missingGtFiles": f.missing_ground_truth,
                "verifiedWithRightSum": true, "files": tree(snapshot.folder.path()),
            });
            if let Some(largest) = &f.largest_code_file {
                got["largestCodeFile"] = json!(largest);
            }
            let name = case["name"].as_str().unwrap();
            if cfg!(windows) && name == "unsafe names" {
                // `\` separates folders there, so `d\e.js` is left out as well.
                assert_eq!(got["files"].as_array().unwrap().len(), 1, "{got}");
                assert_eq!(got["files"][0][0], "ok.js");
                continue;
            }
            let mut expected = expected.clone();
            if cfg!(any(windows, target_os = "macos")) && name == "order and names" {
                // `b.js` and `B.js` are the same file there. What is counted does not change.
                assert_eq!(got["files"].as_array().unwrap().len(), 6, "{got}");
                expected["files"] = got["files"].clone();
            }
            assert_eq!(got, expected, "{name} {key}");
            entry.vulnerable_content_md5.clone_from(&f.computed_md5);
            let folder = snapshot.folder.path().to_owned();
            drop(snapshot);
            assert!(!folder.exists());
            assert!(unpack(&zip, &entry, Phase::A, hide_tests).unwrap().facts.md5_verified);
            assert!(!unpack(&zip, &entry, Phase::B, hide_tests).unwrap().facts.md5_verified);
        }
    }
    for damaged in [&b"not a zip"[..], b""] {
        fs::write(&zip, damaged).unwrap();
        assert!(unpack(&zip, &entry, Phase::A, false).is_err());
    }
}
