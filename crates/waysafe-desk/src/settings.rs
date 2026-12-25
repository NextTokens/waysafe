//! What the owner has set up: model services, tests, and where results are.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use waysafe_core::util::json::document;
use waysafe_core::{Error, Result};
use waysafe_runtime::model::endpoint::{ProviderName, Reasoning, WORKSPACE};

use crate::runs::Who;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub connections: Vec<Connection>,
    pub tests: Vec<TestSet>,
    /// Files with lines like `NAME=key`. They are only read.
    pub key_files: Vec<PathBuf>,
    /// Folders with results of earlier test runs. They are only read.
    pub results: Vec<PathBuf>,
    /// Other devices in the own network can open the page too, as with `waysafe ui --lan`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub lan: bool,
    /// Another address for GitHub's list of published flaws, such as a company's own GitHub.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    /// Own names of runs, by their ID.
    pub names: IndexMap<String, Label>,
}

/// A model service.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Connection {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub base_url: Option<String>,
    /// The name of the key, never the key.
    pub key_name: Option<String>,
    /// Only for a Claude key that is for a whole organization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// How much its models think: low, medium or high.
    pub reasoning: Option<String>,
    pub models: Vec<Model>,
    /// The terms of the service forbid scripts, so it cannot be used for tests.
    pub by_hand_only: bool,
    pub note: String,
    /// A program that has to run for this service. Only the settings file can name one.
    pub helper: Option<Helper>,
}

/// Prices are in dollars for a million tokens.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Model {
    pub name: String,
    pub label: String,
    pub input: Option<f64>,
    pub output: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Helper {
    pub command: Vec<String>,
    pub folder: Option<PathBuf>,
    pub variables: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TestKind {
    /// Real projects before and after a fix, in the form of VLoc Bench.
    Vloc,
    /// OWASP BenchmarkPython.
    Owasp,
    /// RealVuln, with a public ranking.
    Realvuln,
}

impl TestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vloc => "vloc",
            Self::Owasp => "owasp",
            Self::Realvuln => "realvuln",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSet {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub about: String,
    pub kind: TestKind,
    pub folder: PathBuf,
    /// Only these projects. Empty means all.
    #[serde(default)]
    pub ids: Vec<String>,
    #[serde(default)]
    pub cases: usize,
    #[serde(default = "largest")]
    pub max_unzip_kb: u64,
    /// The model that this test is meant for. Only the settings file can name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<Who>,
}

fn largest() -> u64 {
    200_000
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Label {
    pub title: Option<String>,
    pub hidden: bool,
}

const FILE: &str = "settings.json";
const KEYS: &str = "keys.env";

impl Settings {
    pub fn load(data: &Path) -> Result<Self> {
        let path = data.join(FILE);
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| Error::new(format!("Cannot use {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::new(format!("Cannot read {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, data: &Path) -> Result<()> {
        replace(&data.join(FILE), &document(self), false)
    }

    pub fn connection(&self, id: &str) -> Result<&Connection> {
        let found = self.connections.iter().find(|c| c.id == id);
        found.ok_or_else(|| Error::new("This model service is not set up any more."))
    }

    /// From this program's environment, then the owner's files, then what was entered here.
    pub fn key(&self, data: &Path, name: &str) -> Option<String> {
        let own = data.join(KEYS);
        let in_file = |path: &PathBuf| read_keys(&fs::read_to_string(path).ok()?).remove(name);
        std::env::var(name)
            .ok()
            .filter(|key| !key.is_empty())
            .or_else(|| self.key_files.iter().chain([&own]).find_map(in_file))
    }

    /// The workspace to name in each request, from the service or from where the keys are.
    pub fn workspace(&self, data: &Path, service: &Connection) -> Option<String> {
        let of_all = || self.key(data, WORKSPACE);
        service.is_claude().then(|| service.workspace.clone().or_else(of_all)).flatten()
    }

    /// The place that a key comes from, if that is not what was entered here.
    pub fn place_of(&self, name: &str) -> Option<String> {
        if std::env::var(name).is_ok_and(|key| !key.is_empty()) {
            return Some("the environment of this program".to_owned());
        }
        let holds =
            |path: &&PathBuf| fs::read_to_string(path).is_ok_and(|text| read_keys(&text).contains_key(name));
        self.key_files.iter().find(holds).map(|path| path.display().to_string())
    }
}

impl Connection {
    /// Refuses what cannot work or would send source code unencrypted over a network.
    pub fn check(&self) -> Result<()> {
        if ProviderName::parse(&self.provider).is_none() {
            return Err(Error::new("Choose a kind of service."));
        }
        self.reasoning.as_deref().map(Reasoning::parse).transpose()?;
        let is_id = |id: &str| {
            let rest = id.strip_prefix("wrkspc_").unwrap_or_default();
            (1..100).contains(&rest.len()) && rest.chars().all(|c| c.is_ascii_alphanumeric())
        };
        if self.workspace.as_deref().is_some_and(|id| !is_id(id)) {
            return Err(Error::new("The ID of a workspace begins with wrkspc_."));
        }
        let Some(address) = self.base_url.as_deref() else {
            return if self.provider.ends_with("-compatible") {
                Err(Error::new("This kind of service needs an address."))
            } else {
                Ok(())
            };
        };
        let parsed = Url::parse(address).map_err(|_| Error::new("The address is not a valid URL."))?;
        match parsed.scheme() {
            "https" => Ok(()),
            "http" if is_this_computer(&parsed) => Ok(()),
            "http" => Err(Error::new(
                "This address is not encrypted. Source code would be readable on the way. Use https.",
            )),
            _ => Err(Error::new("The address must start with https://.")),
        }
    }

    pub fn is_claude(&self) -> bool {
        self.provider == ProviderName::Anthropic.as_str()
    }

    pub fn is_unencrypted(&self) -> bool {
        self.base_url.as_deref().is_some_and(|url| url.starts_with("http://"))
    }

    pub fn is_local(&self) -> bool {
        self.base_url
            .as_deref()
            .and_then(|url| Url::parse(url).ok())
            .is_some_and(|url| is_this_computer(&url))
    }
}

fn is_this_computer(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn read_keys(text: &str) -> HashMap<String, String> {
    let pairs = text.lines().filter_map(|line| {
        let line = line.trim();
        let (name, value) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
        let value = value.trim();
        let plain = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q));
        (!name.starts_with('#') && !value.is_empty())
            .then(|| (name.trim().to_owned(), plain.unwrap_or(value).to_owned()))
    });
    pairs.collect()
}

pub fn is_key_name(name: &str) -> bool {
    let is_part = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    (3..=60).contains(&name.len())
        && name.chars().all(is_part)
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// Keeps a key in a file that only this user can read.
pub fn save_key(data: &Path, name: &str, key: &str) -> Result<()> {
    let key = key.trim();
    if !is_key_name(name) || key.is_empty() || key.len() > 500 || key.contains(char::is_whitespace) {
        return Err(Error::new("This does not look like a key."));
    }
    let path = data.join(KEYS);
    let mut keys = read_keys(&fs::read_to_string(&path).unwrap_or_default());
    keys.insert(name.to_owned(), key.to_owned());
    let mut lines: Vec<String> = keys.iter().map(|(name, key)| format!("{name}={key}\n")).collect();
    lines.sort();
    replace(&path, &lines.concat(), true)
}

/// Writes a whole new file and then puts it in the place of the old one.
pub fn replace(path: &Path, text: &str, is_secret: bool) -> Result<()> {
    let refused = |e: std::io::Error| Error::new(format!("Cannot write {}: {e}", path.display()));
    let draft = path.with_extension("tmp");
    let _ = fs::remove_file(&draft);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if is_secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = is_secret;
    let mut file = options.open(&draft).map_err(refused)?;
    file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).map_err(refused)?;
    fs::rename(&draft, path).map_err(refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_read_and_kept_apart() {
        let text = "# A=1\nexport A=\"x y\"\n B = 2 \nC=\nD='q'\nnonsense";
        let keys = read_keys(text);
        assert_eq!((keys["A"].as_str(), keys["B"].as_str(), keys["D"].as_str()), ("x y", "2", "q"));
        assert_eq!(keys.len(), 3);
        let folder = tempfile::tempdir().unwrap();
        save_key(folder.path(), "MY_KEY", " abc ").unwrap();
        save_key(folder.path(), "OTHER_KEY", "def").unwrap();
        let settings = Settings::default();
        assert_eq!(settings.key(folder.path(), "MY_KEY").as_deref(), Some("abc"));
        assert_eq!(settings.key(folder.path(), "NO_SUCH_KEY_HERE"), None);
        for (name, key) in [("my key", "abc"), ("MY_KEY", ""), ("MY_KEY", "a\nB=1")] {
            assert!(save_key(folder.path(), name, key).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(folder.path().join(KEYS)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn source_code_never_travels_unencrypted() {
        let connection = |provider: &str, url: Option<&str>| Connection {
            provider: provider.into(),
            base_url: url.map(str::to_owned),
            ..Connection::default()
        };
        assert!(connection("openai", None).check().is_ok());
        assert!(connection("openai-compatible", Some("https://x.example/v1")).check().is_ok());
        assert!(connection("openai-compatible", Some("http://127.0.0.1:1/v1")).check().is_ok());
        for (provider, url) in [
            ("openai-compatible", None),
            ("openai-compatible", Some("http://x.example/v1")),
            ("openai", Some("file:///etc")),
            ("other", None),
        ] {
            assert!(connection(provider, url).check().is_err(), "{provider} {url:?}");
        }
    }
}
