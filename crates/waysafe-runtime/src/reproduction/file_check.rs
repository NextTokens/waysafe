//! Compare a file outside the child. Only the current three measurements
//! participate in the comparison. Stored attempts are history, never proof.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use waysafe_core::manifest::sha256;
use waysafe_core::paths::{absolute, check_boundary, safe_child};
use waysafe_core::types::*;
use waysafe_core::util::{json::compact, path};
use waysafe_core::{Error, Result};

use super::{Environment, MAX_OBSERVATION, OBSERVATION};

pub struct FileCheck {
    pub control_file: String,
    pub control_source: String,
    pub effect_file: String,
    pub effect_text: String,
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Measurement {
    Matched,
    Different,
    Absent,
    Skipped,
}

pub(super) struct Prepared<'a> {
    check: &'a FileCheck,
    source: String,
    replacement: Vec<u8>,
    control_hash: String,
    inputs: Value,
}

impl<'a> Prepared<'a> {
    pub fn new(
        case: &ResearchCase,
        reproducer: &ReproducerSpec,
        environment: &Environment,
        check: &'a FileCheck,
    ) -> Result<Self> {
        let image = match environment {
            Environment::LocalSandbox => {
                return Err(Error::new("An outside check needs --environment isolated or docker."));
            }
            Environment::Docker { image } => Some(image),
            Environment::Isolated => None,
        };
        check_boundary(&check.control_source)?;
        let source = absolute(&check.control_source)?;
        check_boundary(&source)?;
        let manifest = &case.manifest;
        check_boundary(&manifest.root)?;
        if !path::is_absolute(&manifest.root) || manifest.root != case.target {
            return Err(Error::new("The scanned project root does not match the case."));
        }
        let mut names = HashSet::new();
        for file in &manifest.files {
            plain_relative(&file.relative_path)?;
            check_boundary(&file.absolute_path)?;
            if safe_child(&manifest.root, &file.relative_path)? != file.absolute_path
                || !names.insert(file.relative_path.to_lowercase())
            {
                return Err(Error::new("A scanned path is ambiguous or outside the project."));
            }
        }
        let pinned = |name: &str| {
            manifest
                .files
                .iter()
                .find(|f| f.relative_path == name)
                .ok_or_else(|| Error::new(format!("File missing from the scanned snapshot: {name}")))
        };
        let script = pinned(script_name(reproducer)?)?;
        plain_relative(&check.control_file)?;
        plain_relative(&check.effect_file)?;
        let target = pinned(&check.control_file)?;
        if script.relative_path == target.relative_path {
            return Err(Error::new("The control cannot replace the reproducer script."));
        }
        if check.effect_text.is_empty() || check.effect_text.len() > MAX_OBSERVATION as usize {
            return Err(Error::new("The expected effect text must contain 1 to 65536 bytes."));
        }
        if check.effect_file.eq_ignore_ascii_case(OBSERVATION)
            || names.contains(&check.effect_file.to_lowercase())
        {
            return Err(Error::new("The effect must be a new file separate from observation.json."));
        }

        // A change elsewhere in the same project cannot serve as the control.
        let sink = case
            .finding
            .primary_evidence()
            .filter(|e| e.kind == EvidenceKind::Sink && e.file.as_ref() == Some(&check.control_file));
        let Some((line, quote)) = sink.and_then(|e| e.line.zip(e.snippet.as_deref())) else {
            return Err(Error::new("The control must target the finding's quoted sink file and line."));
        };
        let original = read_file(Path::new(&target.absolute_path), target.size)?;
        let replacement = read_file(Path::new(&source), target.size.saturating_add(MAX_OBSERVATION))?;
        if sha256(&original) != target.sha256 || case.origin.finding_id != case.finding.id {
            return Err(Error::new("The finding or cited file has changed since the scan."));
        }
        check_change(&original, &replacement, line, quote)?;
        let control_hash = sha256(&replacement);
        let inputs = json!({
            "findingId": case.finding.id,
            "snapshotSha256": sha256(compact(manifest).as_bytes()),
            "script": script.relative_path,
            "scriptSha256": script.sha256,
            "reproducerSha256": sha256(compact(reproducer).as_bytes()),
            "controlFile": target.relative_path,
            "originalSha256": target.sha256,
            "line": line,
            "controlSource": source,
            "controlSha256": control_hash,
            "effectFile": check.effect_file,
            "expectedSha256": sha256(check.effect_text.as_bytes()),
            "image": image,
        });
        Ok(Self { check, source, replacement, control_hash, inputs })
    }

    pub fn before(&self, workspace: &Path, control: bool) -> Result<()> {
        if control {
            fs::write(workspace.join(&self.check.control_file), &self.replacement)
                .map_err(|e| Error::new(format!("Cannot install the control file: {e}")))?;
        }
        // Also catches aliases on filesystems whose comparison rules differ from Rust's.
        match fs::symlink_metadata(workspace.join(&self.check.effect_file)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(Error::new("The effect file must be absent before each run.")),
        }
    }

    pub fn measure(&self, files: &[ManifestFile], workspace: &Path, control: bool) -> Result<Measurement> {
        for file in files {
            let changed = control && file.relative_path == self.check.control_file;
            let (limit, expected) = if changed {
                (self.replacement.len() as u64, &self.control_hash)
            } else {
                (file.size, &file.sha256)
            };
            let path = workspace.join(&file.relative_path);
            if !read_file(&path, limit).is_ok_and(|bytes| sha256(&bytes) == *expected) {
                return Err(Error::new(format!(
                    "A scanned file changed during the isolated run: {}",
                    file.relative_path
                )));
            }
        }
        let path = workspace.join(&self.check.effect_file);
        if !regular_parents(&path)?
            || fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(Measurement::Absent);
        }
        let bytes = read_file(&path, MAX_OBSERVATION)?;
        Ok(if bytes == self.check.effect_text.as_bytes() {
            Measurement::Matched
        } else {
            Measurement::Different
        })
    }

    pub fn record(&self, run: &mut ReproductionAttempt, result: Measurement) {
        run.extra.insert("fileCheck".into(), json!({"inputs": self.inputs, "result": result}));
    }

    pub fn recheck(&self, manifest: &RunManifest) -> Result<()> {
        if read_file(Path::new(&self.source), self.replacement.len() as u64)? != self.replacement {
            return Err(Error::new("The control file changed during the check."));
        }
        for file in &manifest.files {
            if sha256(&read_file(Path::new(&file.absolute_path), file.size)?) != file.sha256 {
                return Err(Error::new("The scanned project changed during the check."));
            }
        }
        Ok(())
    }
}

/// Parse only launch forms whose script position is known. An arbitrary
/// argument naming a scanned file says nothing about what was executed.
fn script_name(reproducer: &ReproducerSpec) -> Result<&str> {
    let first = reproducer.args.first().map(String::as_str).unwrap_or_default();
    let script = first.strip_prefix("./").unwrap_or(first);
    let supported = match reproducer.command.as_str() {
        "python3" | "python" => script.ends_with(".py"),
        "node" => matches!(path::extname(script), ".js" | ".mjs" | ".cjs"),
        _ => false,
    };
    if !supported || script.starts_with('-') {
        return Err(Error::new(
            "An outside check needs a scanned script directly after python3, python or node.",
        ));
    }
    plain_relative(script)?;
    Ok(script)
}

fn plain_relative(name: &str) -> Result<()> {
    if name.contains('\\') || name.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(Error::new("Use plain relative paths without empty or dot components."));
    }
    safe_child("/", name).map(|_| ())
}

fn check_change(original: &[u8], replacement: &[u8], line: i64, quote: &str) -> Result<()> {
    let (Ok(original), Ok(replacement)) = (std::str::from_utf8(original), std::str::from_utf8(replacement))
    else {
        return Err(Error::new("The control and cited file must be UTF-8 text."));
    };
    // Preserve all bytes outside the edited line, including line endings.
    let mut fixed = replacement.split_inclusive('\n');
    let mut changed = false;
    for (index, before) in original.split_inclusive('\n').enumerate() {
        let after = fixed.next();
        if index as i64 + 1 == line {
            let content = before.trim_end_matches(['\r', '\n']);
            let ending = &before[content.len()..];
            changed = !quote.trim().is_empty()
                && content.contains(quote.trim())
                && after.and_then(|s| s.strip_suffix(ending)).is_some_and(|s| {
                    !s.contains(['\r', '\n']) && !s.trim().is_empty() && s.trim() != content.trim()
                });
        } else if after != Some(before) {
            return Err(Error::new("The control changes code outside the cited sink line."));
        }
    }
    if !changed || fixed.next().is_some() {
        return Err(Error::new("The control must replace just the quoted sink line."));
    }
    Ok(())
}

/// Check from the root down, before inspecting any directory below a link.
/// The child has exited before the worker reads its workspace.
fn regular_parents(path: &Path) -> Result<bool> {
    let mut parent = std::path::PathBuf::new();
    for part in path.parent().unwrap_or(Path::new("")).components() {
        parent.push(part);
        if matches!(part, std::path::Component::Prefix(_) | std::path::Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&parent) {
            Ok(info) if info.is_dir() && !is_link(&info) => {}
            Ok(_) => return Err(Error::new("A checked file's parent must be a regular directory.")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(Error::new(format!("Cannot inspect a checked directory: {e}"))),
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn is_link(info: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    info.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT, including junctions
}

#[cfg(not(windows))]
fn is_link(info: &fs::Metadata) -> bool {
    info.is_symlink()
}

pub(super) fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    if !regular_parents(path)? {
        return Err(Error::new("A checked directory is missing."));
    }
    let info = fs::symlink_metadata(path)
        .map_err(|e| Error::new(format!("Cannot inspect checked file {}: {e}", path.display())))?;
    if !info.is_file() || is_link(&info) || info.len() > limit {
        return Err(Error::new(format!(
            "Expected a regular file of at most {limit} bytes: {}",
            path.display()
        )));
    }
    fs::read(path).map_err(|e| Error::new(format!("Cannot read checked file {}: {e}", path.display())))
}
