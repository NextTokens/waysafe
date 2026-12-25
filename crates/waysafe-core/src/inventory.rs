//! Which files a run looks at. Hidden and git-ignored files are included on purpose;
//! symlinks are never followed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::paths::{self, check_boundary};
use crate::types::{Extra, Inventory, InventoryFile};
use crate::util::{collate::locale_compare, path, text::cmp_utf16};

/// The language of a file, from its lower-case extension or else its lower-case name.
fn language(extension: &str, name: &str) -> Option<&'static str> {
    Some(match extension {
        ".c" | ".h" => "c",
        ".cc" | ".cpp" | ".hpp" => "cpp",
        ".cs" => "csharp",
        ".go" => "go",
        ".java" => "java",
        ".js" | ".mjs" | ".cjs" | ".jsx" => "javascript",
        ".kt" => "kotlin",
        ".php" => "php",
        ".py" => "python",
        ".rb" => "ruby",
        ".rs" => "rust",
        ".scala" => "scala",
        ".swift" => "swift",
        ".ts" | ".mts" | ".cts" | ".tsx" => "typescript",
        ".sh" | ".bash" => "shell",
        ".ps1" => "powershell",
        ".sql" => "sql",
        ".html" | ".htm" | ".ejs" | ".hbs" | ".handlebars" | ".pug" | ".jade" | ".jinja" | ".jinja2"
        | ".j2" | ".njk" | ".twig" | ".erb" | ".vue" | ".svelte" => "template",
        ".json" | ".yaml" | ".yml" | ".toml" | ".xml" | ".ini" | ".conf" | ".cfg" | ".properties" => "config",
        ".tf" | ".hcl" => "iac",
        ".graphql" | ".gql" => "graphql",
        ".proto" => "protobuf",
        _ => match name {
            "dockerfile" => "iac",
            "rakefile" => "ruby",
            "makefile"
            | "procfile"
            | "gemfile"
            | "caddyfile"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "constraints.txt"
            | ".htaccess"
            | ".npmrc" => "config",
            _ => return None,
        },
    })
}

/// Names left out wherever they appear, for files and folders alike. Case matters.
fn is_ignored(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "dist"
            | "build"
            | "coverage"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "vendor"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "poetry.lock"
            | "Cargo.lock"
            | "composer.lock"
            | "Gemfile.lock"
    ) || name.ends_with(".min.js")
        || name.ends_with(".map")
}

/// `root` must be absolute, in the form of `paths::plain`.
pub fn build(root: &str, max_file_bytes: u64) -> Result<Inventory> {
    let mut files = Vec::new();
    let mut skipped_files = 0;
    let mut unreadable = Vec::new();
    let mut folders = vec![PathBuf::from(root)];
    while let Some(folder) = folders.pop() {
        let list = || fs::read_dir(&folder)?.map(|e| e.and_then(|e| Ok((e.file_type()?, e)))).collect();
        let entries: Vec<_> = match list() {
            Ok(entries) => entries,
            // Removed since its parent was read.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) if folder == Path::new(root) => {
                return Err(Error::new(format!("Cannot read {}: {e}", folder.display())));
            }
            Err(_) => {
                unreadable
                    .push(path::relative(root, &paths::plain(&folder.to_string_lossy())).replace('\\', "/"));
                continue;
            }
        };
        for (kind, entry) in entries {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_ignored(&name) {
                continue;
            }
            if kind.is_dir() {
                folders.push(entry.path());
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let absolute = entry.path();
            // A name that is not UTF-8 cannot be written in a report.
            let Some(absolute_path) = paths::text(&absolute) else {
                skipped_files += 1;
                continue;
            };
            if check_boundary(&absolute_path).is_err() {
                skipped_files += 1;
                continue;
            }
            let extension = path::extname(&absolute_path).to_lowercase();
            let Some(language) = language(&extension, &name.to_lowercase()) else { continue };
            // Looked at again without following links, in case it was replaced by one.
            match fs::symlink_metadata(&absolute) {
                Ok(meta) if meta.is_file() && meta.len() <= max_file_bytes => files.push(InventoryFile {
                    relative_path: path::relative(root, &absolute_path).replace('\\', "/"),
                    absolute_path,
                    extension,
                    language: language.to_owned(),
                    size: meta.len(),
                    extra: Extra::new(),
                }),
                _ => skipped_files += 1,
            }
        }
    }
    files.sort_by(|a, b| {
        locale_compare(&a.relative_path, &b.relative_path)
            .then_with(|| cmp_utf16(&a.relative_path, &b.relative_path))
    });
    let languages = count_languages(files.iter().map(|f| f.language.as_str()));
    unreadable.sort_by(|a, b| cmp_utf16(a, b));
    Ok(Inventory {
        root: root.to_owned(),
        files,
        skipped_files,
        languages,
        unreadable_folders: Some(unreadable).filter(|u| !u.is_empty()),
        extra: Extra::new(),
    })
}

/// Files per language, in order of first appearance.
pub fn count_languages<'a>(languages: impl Iterator<Item = &'a str>) -> IndexMap<String, u64> {
    let mut counts = IndexMap::new();
    for language in languages {
        *counts.entry(language.to_owned()).or_insert(0) += 1;
    }
    counts
}
