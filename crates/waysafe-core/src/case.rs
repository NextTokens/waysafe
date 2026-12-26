//! Research cases: a finding that an analyst follows up, kept as one JSON file.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::documents::{Document, open};
use crate::finding::finding_id;
use crate::paths::is_remote_share;
use crate::types::*;
use crate::util::path::{basename, resolve};
use crate::util::text::is_blank;
use crate::util::{json, time};
use crate::{Error, Result};

fn folder(output_dir: &str) -> PathBuf {
    Path::new(output_dir).join("cases")
}

/// The ID comes from the command line, so it must not be able to name another file.
fn file(output_dir: &str, id: &str) -> Result<PathBuf> {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    let is_safe = id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id.len() <= 128
        && id.chars().all(is_plain)
        && !id.contains("..");
    if !is_safe {
        return Err(Error::new(format!("Invalid case ID: {id}")));
    }
    Ok(folder(output_dir).join(format!("{id}.json")))
}

/// What the analyst adds when opening a case.
#[derive(Debug, Clone, Default)]
pub struct CaseDetails {
    pub hypothesis: Option<String>,
    pub entry_point: Option<String>,
    pub trust_boundary: Option<String>,
    pub call_path: Option<String>,
    pub invariant: Option<String>,
}

/// Opens and saves a case. `random` makes the ID unique.
pub fn create(
    report: &ScanReport,
    report_path: &str,
    id: &str,
    details: CaseDetails,
    output_dir: &str,
    random: &str,
) -> Result<ResearchCase> {
    let finding = report.findings.iter().find(|f| f.id == id);
    let finding = finding.ok_or_else(|| Error::new(format!("Finding {id} is not present in the report.")))?;
    if finding.status == FindingStatus::Rejected {
        return Err(Error::new("Rejected findings cannot enter the review queue."));
    }
    let mut finding = finding.clone();
    finding.withdraw_proof();
    let now = time::now_iso();
    let short_time = now[..19].replace([':', '.'], "-");
    let case = ResearchCase {
        schema_version: "1.0".to_owned(),
        id: format!("case-{short_time}-{}{}", &finding_id(&[id])[..8], &random[..4]),
        created_at: now.clone(),
        updated_at: now.clone(),
        origin: CaseOrigin {
            run_id: report.run_id.clone(),
            report_path: resolve("/", report_path),
            finding_id: finding.id.clone(),
            agent: finding.source.clone(),
            extra: Extra::new(),
        },
        target: report.target.clone(),
        status: CaseStatus::Queued,
        hypothesis: details
            .hypothesis
            .unwrap_or_else(|| format!("{}: {}", finding.title, finding.attack_scenario)),
        entry_point: details.entry_point,
        trust_boundary: details.trust_boundary,
        call_path: details.call_path,
        invariant: details.invariant,
        finding: finding.clone(),
        manifest: RunManifest {
            root: report.target.clone(),
            created_at: report.started_at.clone(),
            files: report.manifest.files.clone(),
            extra: Extra::new(),
        },
        environment: report.environment.clone(),
        reproducer: None,
        attempts: vec![],
        notes: vec![CaseNote {
            at: now,
            actor: "analyst".to_owned(),
            note: format!(
                "Case opened from run {} (finding {}, status {}).",
                report.run_id, finding.id, finding.status
            ),
            extra: Extra::new(),
        }],
        extra: Extra::new(),
    };
    save(output_dir, &case)?;
    Ok(case)
}

/// Replaces the file as a whole, so that a crash cannot leave half a case.
pub fn save(output_dir: &str, case: &ResearchCase) -> Result<PathBuf> {
    let path = file(output_dir, &case.id)?;
    let write = || {
        fs::create_dir_all(folder(output_dir))?;
        let draft = path.with_extension(format!("json.{}.tmp", std::process::id()));
        let mut out = fs::File::create(&draft)?;
        out.write_all(json::document(case).as_bytes())?;
        out.sync_all()?;
        fs::rename(&draft, &path)
    };
    write().map_err(|e| Error::new(format!("Cannot save the case to {}: {e}", path.display())))?;
    Ok(path)
}

pub fn load(output_dir: &str, id: &str) -> Result<ResearchCase> {
    let path = file(output_dir, id)?;
    let opened = fs::read_to_string(path).ok().and_then(|text| open(&text).ok());
    match opened.map(|o| o.document) {
        Some(Document::Case(mut case)) => {
            // A local receipt can be edited along with the case. Loading a case
            // never reopens its control path or restores a claim of validation.
            case.extra.remove("checkedProof");
            case.withdraw_proof();
            Ok(*case)
        }
        _ => Err(Error::new(format!("Case not found or unreadable: {id}"))),
    }
}

/// Oldest first. A file that is not a case is left out.
pub fn list(output_dir: &str) -> Vec<ResearchCase> {
    let entries = fs::read_dir(folder(output_dir)).into_iter().flatten().flatten();
    let mut cases: Vec<ResearchCase> = entries
        .filter_map(|entry| load(output_dir, entry.file_name().to_str()?.strip_suffix(".json")?).ok())
        .collect();
    cases.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
    cases
}

impl ResearchCase {
    pub fn add_note(&mut self, actor: &str, note: String) {
        self.updated_at = time::now_iso();
        let at = self.updated_at.clone();
        self.notes.push(CaseNote { at, actor: actor.to_owned(), note, extra: Extra::new() });
    }

    /// A saved case can say anything about itself, and until version 0.4.2 its reproducer's
    /// own word was enough. So it is no proof, whatever it says.
    fn withdraw_proof(&mut self) {
        let was_validated = self.status == CaseStatus::Validated;
        if was_validated {
            self.status = CaseStatus::Unproven;
        }
        if self.finding.withdraw_proof() || was_validated {
            let note =
                "A saved case cannot establish proof. The finding is unproven and a person has to verify it.";
            self.add_note("waysafe", note.to_owned());
        }
    }

    /// What an analyst can do. Nobody can say by hand that a case is validated or that its
    /// reproducer worked.
    pub fn transition(&mut self, to: CaseStatus, note: Option<String>) -> Result<()> {
        use CaseStatus::*;
        let from = self.status;
        let allowed: &[CaseStatus] = match from {
            Queued => &[Approved, Rejected],
            Approved => &[Failed, Rejected],
            Rejected => &[Queued],
            Failed => &[Approved, Rejected, Closed],
            Unproven => &[Approved, Rejected, Closed],
            Validated => &[Closed],
            Closed => &[],
        };
        if !allowed.contains(&to) {
            return Err(Error::new(format!("Invalid case transition: {from} -> {to}")));
        }
        self.status = to;
        self.add_note("analyst", note.unwrap_or_else(|| format!("Status {from} -> {to}.")));
        Ok(())
    }

    pub fn set_reproducer(&mut self, reproducer: ReproducerSpec, note: Option<String>) {
        let ReproducerSpec { command, args, .. } = &reproducer;
        let note = note.unwrap_or_else(|| format!("Reproducer set to \"{command} {}\".", args.join(" ")));
        self.reproducer = Some(reproducer);
        self.add_note("analyst", note);
    }
}

/// Splits a command line at spaces, except in quotes. There is no shell: `$`, `*` and `~`
/// have no meaning.
pub fn split_command(raw: &str) -> Result<Vec<String>> {
    let mut words = vec![];
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('"') if c == '\\' && chars.peek().is_some() => {
                word.get_or_insert_default().extend(chars.next())
            }
            Some(q) if c == q => quote = None,
            Some(_) => word.get_or_insert_default().push(c),
            None if matches!(c, '"' | '\'') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if is_blank(c) => words.extend(word.take()),
            None => word.get_or_insert_default().push(c),
        }
    }
    if let Some(quote) = quote {
        return Err(Error::new(format!("Unterminated {quote} quote in --reproducer-command.")));
    }
    words.extend(word);
    Ok(words)
}

/// Programs that reach other machines, or that would run a whole script given as text.
const REFUSED_PROGRAMS: &[&str] = &[
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "sftp",
    "ftp",
    "telnet",
    "tftp",
    "nslookup",
    "dig",
    "ping",
    "certutil",
    "bitsadmin",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
];

/// An analyst approves one program with its arguments, so it must be exactly that.
pub fn check_reproducer(reproducer: &ReproducerSpec) -> Result<()> {
    static COMPOUND: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"&&|\|\||;|\||`|\$\(|\r|\n|<|>").expect("a valid pattern"));
    let refused = |text: String| Err(Error::new(text));
    let program = reproducer.command.trim_matches(is_blank);
    if program.is_empty() {
        return refused("Reproducer command must not be empty.".to_owned());
    }
    let words = [&[program.to_owned()], reproducer.args.as_slice()].concat();
    let whole = words.join(" ");
    if COMPOUND.is_match(&whole) {
        return refused(format!(
            "Reproducer command contains compound shell syntax, which single-executable approval refuses: \"{whole}\". Place multiple steps in a local script file instead."
        ));
    }
    if is_remote_share(program) || is_remote_share(&whole) {
        return refused(format!(
            "Reproducer command references a network path: \"{whole}\". Reproducers must execute from the local pinned snapshot."
        ));
    }
    let posix = program.replace('\\', "/");
    let name = basename(&posix).to_lowercase();
    let name =
        [".exe", ".cmd", ".bat", ".com"].iter().find_map(|end| name.strip_suffix(end)).unwrap_or(&name);
    if REFUSED_PROGRAMS.contains(&name) {
        return refused(format!(
            "Reproducer executable \"{program}\" is not allowed (network utilities and shell interpreters are blocked). Invoke the target runtime directly on a local script."
        ));
    }
    Ok(())
}
