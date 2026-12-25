//! The code of a repository, in order of the ranking, and what in it belongs together. From
//! this a model gets everything it needs for one question, so that it needs no tools.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::LazyLock;

use regex::Regex;
use waysafe_core::types::Inventory;
use waysafe_core::util::text::{decode_utf8, split_lines};

use super::classes::{CLASSES, Class};
use super::code::is_supported;
use super::{MeasuredPart, Source, rank};

const LINE_CHARS: usize = 400;

pub struct File {
    pub path: String,
    pub lines: Vec<String>,
    /// The most likely ones first.
    pub parts: Vec<MeasuredPart>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place {
    pub file: usize,
    /// From 1, both inclusive.
    pub first: usize,
    pub last: usize,
}

pub struct Project {
    /// The most likely ones first. Tests are left out.
    pub files: Vec<File>,
    defined: HashMap<String, Vec<Place>>,
}

static CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*[?!]?)[ \t]*(?:::<[^>\n]*>)?\(").expect("a valid pattern")
});

/// Names that say nothing about which function is meant.
const COMMON: &[&str] = &[
    "if", "for", "while", "switch", "catch", "return", "function", "func", "fn", "new", "sizeof", "len",
    "append", "make", "print", "println", "printf", "format", "str", "int", "string", "super", "this",
    "self", "assert", "get", "set", "add", "put", "size", "push", "pop", "map", "filter", "forEach", "error",
    "Error", "log", "debug", "info", "warn", "close", "toString", "equals", "hashCode", "length", "join",
    "split", "replace", "indexOf", "slice", "concat", "keys", "values", "has", "delete", "match", "test",
    "call", "apply", "then", "from", "into", "unwrap", "clone", "Some", "Ok", "Err", "None", "require",
    "read", "write",
];

impl Project {
    /// `cwes` can be empty: then every kind of weakness counts.
    pub fn read(inventory: &Inventory, cwes: &[u32]) -> Self {
        // A name with a line end could pretend to be something else than a name.
        let is_plain = |path: &str| !path.chars().any(char::is_control);
        let files: Vec<_> = inventory
            .files
            .iter()
            .filter(|f| is_supported(&f.language) && is_plain(&f.relative_path))
            .collect();
        let texts: Vec<String> = files
            .iter()
            .map(|f| fs::read(&f.absolute_path).map(|bytes| decode_utf8(&bytes)).unwrap_or_default())
            .collect();
        let sources: Vec<Source> = files
            .iter()
            .zip(&texts)
            .map(|(f, text)| Source { path: &f.relative_path, language: &f.language, text })
            .collect();
        let mut classes = Class::of(cwes);
        if classes.is_empty() {
            classes = CLASSES.iter().collect();
        }
        let files: Vec<File> = rank(&sources, &classes)
            .into_iter()
            .map(|r| File {
                path: sources[r.file].path.to_owned(),
                // The same lines as in the evidence check.
                lines: split_lines(sources[r.file].text).into_iter().map(str::to_owned).collect(),
                parts: r.parts,
            })
            .collect();
        let mut defined: HashMap<String, Vec<Place>> = HashMap::new();
        for (file, f) in files.iter().enumerate() {
            for function in f.parts.iter().filter_map(|p| p.function.as_ref()) {
                let place = Place { file, first: function.first, last: function.last };
                defined.entry(function.name.clone()).or_default().push(place);
            }
        }
        Self { files, defined }
    }

    /// Numbered lines.
    pub fn show(&self, file: usize, first: usize, last: usize) -> String {
        let lines = &self.files[file].lines;
        let mut out = String::new();
        for number in first.max(1)..=last.min(lines.len()) {
            let line = &lines[number - 1];
            let end = line.char_indices().nth(LINE_CHARS).map_or(line.len(), |(at, _)| at);
            out.push_str(&format!("{number}: {}\n", &line[..end]));
        }
        out
    }

    /// The whole file, or if it is too long its beginning and its most relevant functions.
    /// The code around `line` comes first. Also whether it is whole.
    pub fn view(&self, file: usize, most: usize, line: Option<usize>) -> (String, bool) {
        let f = &self.files[file];
        let whole = self.show(file, 1, f.lines.len());
        if whole.len() <= most {
            return (whole, true);
        }
        let size = |line: usize| f.lines[line - 1].len().min(LINE_CHARS) + 7;
        let mut kept: HashSet<usize> = HashSet::new();
        let mut used = 0;
        let head = 40.min(f.lines.len());
        let functions = f.parts.iter().filter_map(|p| p.function.as_ref()).map(|f| (f.first, f.last));
        let near = line.map(|line| (line.saturating_sub(150).max(1), line + 150));
        for (first, last) in near.into_iter().chain([(1, head)]).chain(functions) {
            let last = last.min(first + 400).min(f.lines.len());
            let new: Vec<usize> = (first..=last).filter(|line| !kept.contains(line)).collect();
            let cost: usize = new.iter().map(|line| size(*line)).sum();
            if used + cost <= most {
                used += cost;
                kept.extend(new);
            }
        }
        let mut lines: Vec<usize> = kept.into_iter().collect();
        lines.sort_unstable();
        let mut out = String::new();
        for run in lines.chunk_by(|a, b| a + 1 == *b) {
            if !out.is_empty() {
                out.push_str("...\n");
            }
            out.push_str(&self.show(file, run[0], run[run.len() - 1]));
        }
        (out, false)
    }

    /// The function that a name in `file` most likely means: one in the same file, then in
    /// the same folder, then the only one there is.
    pub fn find(&self, name: &str, file: usize) -> Option<Place> {
        let name = name.trim().trim_end_matches("()");
        let name = name.rsplit(['.', ':', '#', '/']).next().unwrap_or(name);
        let places = self.defined.get(name)?;
        let folder = |file: usize| self.files[file].path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let near = places.iter().find(|p| p.file == file);
        let near = near.or_else(|| places.iter().find(|p| folder(p.file) == folder(file)));
        near.or(places.first().filter(|_| places.len() <= 2)).copied()
    }

    /// The innermost function around a line.
    pub fn around(&self, file: usize, line: usize) -> Option<Place> {
        let functions = self.files.get(file)?.parts.iter().filter_map(|p| p.function.as_ref());
        let holds = functions.filter(|f| (f.first..=f.last).contains(&line));
        holds.max_by_key(|f| f.first).map(|f| Place { file, first: f.first, last: f.last })
    }

    pub fn name(&self, place: Place) -> &str {
        let parts = self.files[place.file].parts.iter().filter_map(|p| p.function.as_ref());
        let mut same = parts.filter(|f| f.first == place.first && f.last == place.last);
        same.next().map_or("", |f| &f.name)
    }

    /// The functions that these lines call, as they are written there.
    pub fn called(&self, at: Place) -> Vec<Place> {
        let lines = &self.files[at.file].lines;
        let mut seen = HashSet::from([at]);
        let mut found = vec![];
        for line in &lines[at.first - 1..at.last.min(lines.len())] {
            let line = &line[..line.char_indices().nth(LINE_CHARS).map_or(line.len(), |(at, _)| at)];
            for name in CALL.captures_iter(line).filter_map(|c| c.get(1)).map(|m| m.as_str()) {
                if name.len() > 2
                    && !COMMON.contains(&name)
                    && let Some(place) = self.find(name, at.file)
                    && seen.insert(place)
                {
                    found.push(place);
                }
            }
        }
        found
    }

    /// Lines that use the function's name in a call, outside of itself.
    pub fn callers(&self, of: Place, most: usize) -> Vec<(usize, usize)> {
        let name = self.name(of);
        let mut found = vec![];
        if name.len() < 4 || COMMON.contains(&name) {
            return found;
        }
        for (file, f) in self.files.iter().enumerate() {
            for (at, line) in f.lines.iter().enumerate() {
                let number = at + 1;
                let is_inside = file == of.file && (of.first..=of.last).contains(&number);
                if is_inside || !line.contains(name) || line.len() > 2000 {
                    continue;
                }
                let start = line.trim_start();
                let is_comment = ["//", "*", "#", "/*"].iter().any(|mark| start.starts_with(mark));
                let is_call = CALL.captures_iter(line).any(|c| &c[1] == name);
                // The line where another function of this name begins is no call.
                let is_header =
                    self.around(file, number).is_some_and(|p| p.first == number && self.name(p) == name);
                if is_call && !is_comment && !is_header {
                    found.push((file, number));
                    if found.len() == most {
                        return found;
                    }
                }
            }
        }
        found
    }

    /// Several places as one text, as many as fit. Each has its path above it.
    pub fn excerpts(&self, places: &[Place], lines: usize, most: usize) -> String {
        let mut out = String::new();
        for place in places {
            let last = place.last.min(place.first + lines - 1);
            let rest = if last < place.last { "...\n" } else { "" };
            let text = format!(
                "// {}\n{}{rest}\n",
                self.files[place.file].path,
                self.show(place.file, place.first, last)
            );
            if out.len() + text.len() <= most {
                out.push_str(&text);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waysafe_core::{inventory, paths};

    fn project(files: &[(&str, &str)]) -> Project {
        let folder = tempfile::tempdir().expect("a folder");
        for (path, text) in files {
            let path = folder.path().join(path);
            fs::create_dir_all(path.parent().expect("a parent")).expect("a folder");
            fs::write(path, text).expect("written");
        }
        let root = folder.path().canonicalize().expect("a path");
        Project::read(&inventory::build(&paths::text(&root).expect("UTF-8"), 1 << 20).expect("read"), &[22])
    }

    #[test]
    fn what_belongs_together_is_found() {
        let p = project(&[
            (
                "a/one.go",
                "package a\n\nfunc Open(name string) {\n\tcheck(name)\n\thelper(name)\n}\n\nfunc check(s string) {\n}\n",
            ),
            (
                "b/two.go",
                "package b\n\nfunc check(s string) {\n}\n\nfunc helper(s string) {\n}\n\nfunc Run() {\n\t// Open(x)\n\ta.Open(x)\n}\n",
            ),
        ]);
        let file = |path: &str| p.files.iter().position(|f| f.path == path).expect("there");
        let (one, two) = (file("a/one.go"), file("b/two.go"));
        let open = p.find("a.Open", two).expect("defined once");
        assert_eq!(open, Place { file: one, first: 3, last: 6 });
        // `check` of the same file, `helper` because there is only one.
        assert_eq!(
            p.called(open),
            [Place { file: one, first: 8, last: 9 }, Place { file: two, first: 6, last: 7 }]
        );
        assert_eq!(p.callers(open, 5), [(two, 11)]);
        assert_eq!(p.around(two, 11).map(|place| p.name(place)), Some("Run"));
        assert_eq!(
            p.excerpts(&[open], 2, 1000),
            "// a/one.go\n3: func Open(name string) {\n4: \tcheck(name)\n...\n\n"
        );
    }

    #[test]
    fn a_long_file_is_shown_in_parts() {
        let filler: String = (0..60).map(|n| format!("func plain{n}(a int) {{\n\treturn\n}}\n")).collect();
        let text = format!("package a\n{filler}func OpenFile(path string) {{\n\tos.Open(path)\n}}\n");
        let p = project(&[("a.go", &text)]);
        let (view, is_whole) = p.view(0, 1200, None);
        assert!(!is_whole && view.len() <= 1300, "{}", view.len());
        assert!(view.contains("os.Open(path)") && view.contains("...\n"), "{view}");
        assert!(p.view(0, 100_000, None).1);
    }
}
