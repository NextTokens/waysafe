//! One case of the OWASP benchmark in a folder of its own, without the expected results or
//! the other cases.

use std::fs;
use std::path::{Path, PathBuf};

use waysafe_core::{Error, Result, paths};

use crate::owasp::{Case, alias_of, neutralize, read_expected};

pub struct Workspace {
    /// Removed when this is dropped.
    pub folder: tempfile::TempDir,
    pub target: String,
    /// The name that stands for the real one, if the case is neutral.
    pub alias: Option<String>,
}

pub fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|e| Error::new(format!("Cannot read {}: {e}", path.display())))
}

pub fn load_expected(benchmark: &Path) -> Result<(String, Vec<Case>)> {
    read_expected(&read(&benchmark.join("expectedresults-0.1.csv"))?)
}

pub fn source_path(benchmark: &Path, test_name: &str) -> PathBuf {
    benchmark.join("testcode").join(format!("{test_name}.py"))
}

pub fn prepare(benchmark: &Path, test_name: &str, neutral: bool) -> Result<Workspace> {
    let source = read(&source_path(benchmark, test_name))?;
    let refused = |e: std::io::Error| Error::new(format!("Cannot prepare the case {test_name}: {e}"));
    let folder = tempfile::Builder::new()
        .prefix("waysafe-owasp-case-")
        .tempdir_in(paths::temp_dir())
        .map_err(refused)?;
    let helpers = folder.path().join("helpers");
    copy(&benchmark.join("helpers"), &helpers).map_err(refused)?;
    let (target, source, alias) = if neutral {
        // This file name would give the benchmark away.
        let database = helpers.join("db_sqlite.py");
        let code = read(&database)?.replace("benchmark-sqlite3.db", "app-sqlite3.db");
        fs::write(database, code).map_err(refused)?;
        let alias = alias_of(test_name);
        (format!("routes/{alias}.py"), neutralize(&source, test_name)?, Some(alias))
    } else {
        (format!("testcode/{test_name}.py"), source, None)
    };
    let path = folder.path().join(&target);
    fs::create_dir_all(path.parent().unwrap_or(folder.path())).map_err(refused)?;
    fs::write(path, source).map_err(refused)?;
    Ok(Workspace { folder, target, alias })
}

fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model that finds the answers, or the benchmark's name, measures nothing.
    #[test]
    fn a_neutral_workspace_gives_nothing_away() {
        let benchmark = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = benchmark.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write("expectedresults-0.1.csv", "BenchmarkTest00001,cmdi,true,78\n");
        write("helpers/db_sqlite.py", "name = 'benchmark-sqlite3.db'\n");
        write("testcode/BenchmarkTest00002.py", "other = 1\n");
        write(
            "testcode/BenchmarkTest00001.py",
            "\"\"\"\nOWASP Benchmark for Python v0.1\n\"\"\"\ndef init(app):\n    @app.route('/benchmark/cmdi-00/BenchmarkTest00001')\n    def BenchmarkTest00001_post():\n        return 'web/cmdi-00/BenchmarkTest00001.html'\n",
        );
        let workspace = prepare(benchmark.path(), "BenchmarkTest00001", true).unwrap();
        let (mut names, mut folders) = (vec![], vec![workspace.folder.path().to_owned()]);
        while let Some(folder) = folders.pop() {
            for path in fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()) {
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                let name =
                    path.strip_prefix(workspace.folder.path()).unwrap().to_str().unwrap().replace('\\', "/");
                let text = format!("{name} {}", read(&path).unwrap()).to_lowercase();
                assert!(!["benchmark", "owasp", "cmdi"].iter().any(|word| text.contains(word)), "{text}");
                names.push(name);
            }
        }
        names.sort();
        assert_eq!(names, ["helpers/db_sqlite.py".to_owned(), workspace.target.clone()]);
    }
}
