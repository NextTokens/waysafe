//! Asks GitHub which flaws of a project are public already, which version is the newest, and
//! whether it takes private reports.
//! A review can take the list as a hint, and a person can compare a new finding with it. Only
//! the name of the project is sent.

use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use reqwest::{Client, redirect};
use serde_json::Value;
use waysafe_core::known::KnownFlaw;
use waysafe_core::{Error, Result, TOOL_NAME};

pub const GITHUB: &str = "https://api.github.com";
const MOST: usize = 100;

/// `owner/name`, also out of an address on GitHub.
pub fn repository(text: &str) -> Option<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:https?://|ssh://)?(?:[^@/\s]+@)?github\.com[:/])?([\w-][\w.-]*)/([\w.-]+?)(?:\.git)?/?$",
        )
        .expect("a valid pattern")
    });
    let found = NAME.captures(text.trim())?;
    Some(format!("{}/{}", &found[1], &found[2])).filter(|name| !name.ends_with("/.") && !name.contains(".."))
}

/// Where a folder was cloned from, if that is GitHub. Reads a file and runs nothing.
pub fn origin(folder: &Path) -> Option<String> {
    let config = std::fs::read_to_string(folder.join(".git/config")).ok()?;
    let mut remotes = config.split('[').filter(|part| part.starts_with("remote \""));
    let own = remotes.clone().find(|part| part.starts_with("remote \"origin\""));
    let urls = own.or_else(|| remotes.next())?.lines();
    urls.filter_map(|line| line.trim().strip_prefix("url")?.trim().strip_prefix('=')).find_map(repository)
}

/// The newest ones first, at most 100.
pub async fn published(api: &str, repository: &str) -> Result<Vec<KnownFlaw>> {
    let question = format!("security-advisories?state=published&sort=published&per_page={MOST}");
    let answer = ask(api, repository, &question, "application/vnd.github+json").await?;
    let body: Value = serde_json::from_str(&answer).map_err(|_| unreadable())?;
    Ok(body.as_array().ok_or_else(unreadable)?.iter().map(flaw).collect())
}

/// The newest commit of the main branch.
pub async fn newest_commit(api: &str, repository: &str) -> Result<String> {
    let answer = ask(api, repository, "commits/HEAD", "application/vnd.github.sha").await?;
    let commit = answer.trim();
    let is_commit = commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit());
    if is_commit { Ok(commit.to_lowercase()) } else { Err(unreadable()) }
}

/// Whether the project takes reports through GitHub's private form.
pub async fn has_private_form(api: &str, repository: &str) -> Result<bool> {
    let answer =
        ask(api, repository, "private-vulnerability-reporting", "application/vnd.github+json").await?;
    let body: Value = serde_json::from_str(&answer).map_err(|_| unreadable())?;
    body["enabled"].as_bool().ok_or_else(unreadable)
}

fn unreadable() -> Error {
    Error::new("GitHub gave an answer that cannot be read.")
}

async fn ask(api: &str, repository: &str, question: &str, form: &str) -> Result<String> {
    let failed = |e: reqwest::Error| Error::new(format!("GitHub does not answer: {}", e.without_url()));
    let client = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::limited(3))
        .timeout(Duration::from_secs(20))
        .user_agent(TOOL_NAME)
        .build()
        .map_err(failed)?;
    let address = format!("{api}/repos/{repository}/{question}");
    let answer = client.get(address).header("accept", form).send().await;
    let answer = answer.map_err(failed)?;
    match answer.status().as_u16() {
        200 => {}
        404 => return Err(Error::new(format!("GitHub has no public project {repository}."))),
        403 | 429 => {
            return Err(Error::new("GitHub allows no more questions for now. Try again in an hour."));
        }
        status => return Err(Error::new(format!("GitHub answered with status {status}."))),
    }
    answer.text().await.map_err(failed)
}

fn flaw(a: &Value) -> KnownFlaw {
    let text = |name: &str| a[name].as_str().unwrap_or_default().to_owned();
    KnownFlaw {
        id: text("ghsa_id"),
        title: text("summary"),
        description: text("description").chars().take(4000).collect(),
        published: text("published_at"),
        cwes: a["cwe_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        url: text("html_url"),
    }
}

/// How much a known flaw looks like a finding: 0 is not at all. A hint for a person, who has
/// to compare the two. It never says that a finding is new.
pub fn likeness(flaw: &KnownFlaw, cwe: Option<&str>, file: Option<&str>, words: &str) -> u32 {
    let public = format!("{} {}", flaw.title, flaw.description).to_lowercase();
    let name = file.and_then(|file| file.rsplit('/').next()).map(str::to_lowercase);
    let mut score = 0;
    if cwe.is_some_and(|cwe| flaw.cwes.iter().any(|c| c.eq_ignore_ascii_case(cwe))) {
        score += 2;
    }
    if name.is_some_and(|name| name.len() > 4 && public.contains(&name)) {
        score += 3;
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let title = flaw.title.to_lowercase();
    let public: std::collections::HashSet<&str> = title.split(|c| !is_word(c)).collect();
    let words = words.to_lowercase();
    let mut own: Vec<&str> = words.split(|c| !is_word(c)).filter(|w| w.len() > 5).collect();
    own.sort_unstable();
    own.dedup();
    score + own.iter().filter(|w| public.contains(*w)).count().min(3) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_projects_are_read() {
        for text in [
            "a-b/c.d",
            "https://github.com/a-b/c.d",
            "git@github.com:a-b/c.d.git",
            "https://x:y@github.com/a-b/c.d/",
        ] {
            assert_eq!(repository(text).as_deref(), Some("a-b/c.d"), "{text}");
        }
        for text in ["", "a", "a/b/c", "../b", "a/..", "https://example.com/a/b", "a/b?x=1", "a b/c"] {
            assert_eq!(repository(text), None, "{text}");
        }
        let folder = tempfile::tempdir().unwrap();
        assert_eq!(origin(folder.path()), None);
        std::fs::create_dir(folder.path().join(".git")).unwrap();
        let config = "[core]\n\tbare = false\n[remote \"fork\"]\n\turl = git@github.com:me/x.git\n[remote \"origin\"]\n\turl = https://github.com/they/x\n\tfetch = +refs\n";
        std::fs::write(folder.path().join(".git/config"), config).unwrap();
        assert_eq!(origin(folder.path()).as_deref(), Some("they/x"));
    }

    #[test]
    fn similar_flaws_come_first() {
        let flaw = |title: &str, cwe: &str| KnownFlaw {
            title: title.into(),
            cwes: vec![cwe.into()],
            ..Default::default()
        };
        let like = |known: &KnownFlaw| {
            likeness(known, Some("CWE-1333"), Some("lib/template.rb"), "Pattern in template is quadratic")
        };
        assert_eq!(like(&flaw("Quadratic pattern in template.rb", "CWE-1333")), 8);
        assert_eq!(like(&flaw("Header injection", "CWE-113")), 0);
    }
}
