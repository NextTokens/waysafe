//! `waysafe report` as a user runs it, with nothing else on the PATH.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn stored(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/expected").join(name)
}

fn waysafe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_waysafe")).args(args).env_clear().output().unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("waysafe-cli-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    /// A stored report whose durations are numbers again.
    fn report(&self) -> String {
        let path = self.0.join("report.json");
        let json = fs::read_to_string(stored("reports/accuracy.json")).unwrap();
        fs::write(&path, json.replace(r#""<duration>""#, "0")).unwrap();
        path.to_str().unwrap().to_owned()
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn shows_a_report_whose_source_folder_is_gone() {
    let dir = Dir::new("show");
    let out = waysafe(&["report", "show", &dir.report()]);
    assert_eq!(text(&out.stderr), "");
    assert_eq!(text(&out.stdout), fs::read_to_string(stored("reports/accuracy.md")).unwrap());
    assert!(out.status.success());
}

#[test]
fn converts_to_a_new_file_only() {
    let dir = Dir::new("convert");
    let (report, output) = (dir.report(), dir.path("out.sarif"));
    let before = fs::read(&report).unwrap();
    let args = ["report", "convert", &report, "--to", "sarif", "--output", &output];
    assert!(waysafe(&args).status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "waysafe");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 29);

    // A second run must not overwrite, not even the report itself.
    assert_eq!(waysafe(&args).status.code(), Some(1));
    let over = waysafe(&["report", "convert", &report, "--to", "markdown", "--output", &report]);
    assert_eq!(over.status.code(), Some(1));
    assert_eq!(fs::read(&report).unwrap(), before);
}

#[test]
fn reports_of_schema_1_say_what_was_not_recorded() {
    let dir = Dir::new("schema-1");
    let mut report: serde_json::Value = serde_json::from_slice(&fs::read(dir.report()).unwrap()).unwrap();
    report["schemaVersion"] = "1.0".into();
    for key in ["runStatus", "runStatusReasons", "manifest", "environment"] {
        report.as_object_mut().unwrap().remove(key);
    }
    let path = dir.path("schema-1.json");
    fs::write(&path, report.to_string()).unwrap();
    let out = waysafe(&["report", "show", &path]);
    assert!(text(&out.stdout).contains("- Run status: not recorded\n- Manifest files: not recorded\n"));
    assert!(text(&out.stderr).contains("schema 1.0"));
    assert!(out.status.success());
}

#[test]
fn refuses_other_files() {
    let dir = Dir::new("refuse");
    let path = dir.path("x.json");
    fs::write(&path, r#"{"runId":"r","messages":[]}"#).unwrap();
    let out = waysafe(&["report", "show", &path]);
    assert!(text(&out.stderr).contains("is a transcript, not a report"));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(waysafe(&["report", "show", &dir.path("missing.json")]).status.code(), Some(1));
    assert_eq!(waysafe(&["report", "nonsense"]).status.code(), Some(1));
    assert_eq!(waysafe(&["--help"]).status.code(), Some(0));
}
