//! Reads source code without a parser, in the same way for every language: which text is
//! comment or string, and where functions begin and end. It is approximate on purpose. An
//! error here moves a file in the ranking, it does not become a finding.

use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `//` comments, `"` strings, `'` for one character
    C,
    Go,
    Rust,
    JavaScript,
    Php,
    Python,
    Ruby,
}

fn style(language: &str) -> Option<Style> {
    Some(match language {
        "c" | "cpp" | "csharp" | "java" | "kotlin" | "scala" | "swift" => Style::C,
        "go" => Style::Go,
        "rust" => Style::Rust,
        "javascript" | "typescript" => Style::JavaScript,
        "php" => Style::Php,
        "python" => Style::Python,
        "ruby" => Style::Ruby,
        _ => return None,
    })
}

pub fn is_supported(language: &str) -> bool {
    style(language).is_some()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    /// From 1, both inclusive.
    pub first: usize,
    pub last: usize,
}

pub struct Code {
    /// Lines without comments.
    pub lines: Vec<String>,
    /// Lines without comments and without the contents of strings.
    pub bare: Vec<String>,
    /// In the order of their first lines. They can lie in one another.
    pub functions: Vec<Function>,
}

impl Code {
    pub fn read(language: &str, text: &str) -> Option<Self> {
        let style = style(language)?;
        let (code, bare) = strip(style, text);
        let starts: Vec<usize> =
            std::iter::once(0).chain(bare.match_indices('\n').map(|(at, _)| at + 1)).collect();
        let mut functions = match style {
            Style::Python | Style::Ruby => indented(style, &bare),
            _ => braced(style, &bare, &starts),
        };
        functions.sort_by_key(|f| (f.first, std::cmp::Reverse(f.last)));
        let split = |text: &str| text.split('\n').map(str::to_owned).collect();
        Some(Self { lines: split(&code), bare: split(&bare), functions })
    }

    /// For each line the innermost function that it belongs to.
    pub fn owners(&self) -> Vec<Option<usize>> {
        let mut owners = vec![None; self.lines.len()];
        // Later ones start later, so the innermost is written last.
        for (at, f) in self.functions.iter().enumerate() {
            let end = f.last.min(owners.len());
            for owner in &mut owners[f.first - 1..end] {
                *owner = Some(at);
            }
        }
        owners
    }
}

/// The text without comments, and the text without comments and strings. Both keep every
/// line end and the length in bytes.
fn strip(style: Style, text: &str) -> (String, String) {
    let bytes = text.as_bytes();
    let mut code = bytes.to_vec();
    let mut bare = bytes.to_vec();
    let blank = |target: &mut [u8]| target.iter_mut().filter(|b| **b != b'\n').for_each(|b| *b = b' ');
    let is = |at: usize, what: &str| bytes[at..].starts_with(what.as_bytes());
    let line_end = |at: usize| bytes[at..].iter().position(|b| *b == b'\n').map_or(bytes.len(), |n| at + n);
    let find = |at: usize, what: &str| {
        let what = what.as_bytes();
        bytes[at.min(bytes.len())..]
            .windows(what.len())
            .position(|w| w == what)
            .map_or(bytes.len(), |n| at + n + what.len())
    };
    // The end of a string that starts at `at` with one quote.
    let quoted = |at: usize, spans_lines: bool, has_escapes: bool| {
        let quote = bytes[at];
        let mut i = at + 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if has_escapes => i += 1,
                b'\n' if !spans_lines => return i,
                b if b == quote => return i + 1,
                _ => {}
            }
            i += 1;
        }
        bytes.len()
    };
    let slashes = !matches!(style, Style::Python | Style::Ruby);
    let hashes = matches!(style, Style::Python | Style::Ruby | Style::Php);
    let mut i = 0;
    // The last byte that was neither blank nor in a comment, to tell a division from a pattern.
    let mut before = b'\n';
    let mut line_is_empty = true;
    while i < bytes.len() {
        let b = bytes[i];
        let is_comment = (slashes && (is(i, "//") || is(i, "/*")))
            || (hashes && b == b'#' && !is(i, "#["))
            || (style == Style::Ruby && line_is_empty && is(i, "=begin"));
        if is_comment {
            let end = if is(i, "/*") {
                find(i + 2, "*/")
            } else if is(i, "=begin") {
                find(i, "\n=end")
            } else {
                line_end(i)
            };
            blank(&mut code[i..end]);
            blank(&mut bare[i..end]);
            i = end;
            continue;
        }
        let end = match b {
            b'"' if matches!(style, Style::C | Style::Python) && is(i, "\"\"\"") => {
                Some(find(i + 3, "\"\"\""))
            }
            b'\'' if style == Style::Python && is(i, "'''") => Some(find(i + 3, "'''")),
            b'r' | b'b' if style == Style::Rust && !is_word(before) => raw_string(bytes, i),
            b'"' => Some(quoted(i, matches!(style, Style::Rust | Style::Php | Style::Ruby), true)),
            b'\'' if matches!(style, Style::JavaScript | Style::Python) => Some(quoted(i, false, true)),
            b'\'' if matches!(style, Style::Php | Style::Ruby) => Some(quoted(i, true, true)),
            // One character, and not the name of a lifetime or a symbol.
            b'\'' if bytes.get(i + 1) == Some(&b'\\') => Some(quoted(i, false, true)),
            b'\'' => {
                let next = text.get(i + 1..).and_then(|rest| rest.chars().next()).map_or(1, char::len_utf8);
                (bytes.get(i + 1 + next) == Some(&b'\'')).then_some(i + 2 + next)
            }
            b'`' if style == Style::Go => Some(quoted(i, true, false)),
            b'`' if style == Style::JavaScript => Some(quoted(i, true, true)),
            b'/' if style == Style::JavaScript && b"(,=:[!&|?{};\n+>".contains(&before) => pattern(bytes, i),
            _ => None,
        };
        if let Some(end) = end {
            let end = end.min(bytes.len());
            let is_long = style == Style::Python && (is(i, "\"\"\"") || is(i, "'''"));
            if is_long && line_is_empty {
                // A string that stands alone is documentation.
                blank(&mut code[i..end]);
                blank(&mut bare[i..end]);
            } else if end > i + 2 {
                blank(&mut bare[i + 1..end - 1]);
            }
            before = b'"';
            line_is_empty = bytes[i..end].contains(&b'\n');
            i = end.max(i + 1);
            continue;
        }
        if b == b'\n' {
            line_is_empty = true;
            if style != Style::JavaScript {
                before = b;
            }
        } else if !b.is_ascii_whitespace() {
            line_is_empty = false;
            before = b;
        } else if is_word(before) {
            before = b' ';
        }
        i += 1;
    }
    // Only whole characters were replaced, except where a string ended in the middle of one.
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap_or_else(|e| lossy(e.into_bytes()));
    (text(code), text(bare))
}

/// Keeps the length, which a replacement character would change.
fn lossy(bytes: Vec<u8>) -> String {
    bytes.into_iter().map(|b| if b.is_ascii() { char::from(b) } else { ' ' }).collect()
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// `r"…"`, `r#"…"#`, `br"…"` in Rust.
fn raw_string(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    if bytes[i] == b'b' {
        i += 1;
    }
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    i += 1;
    let hashes = bytes[i..].iter().take_while(|b| **b == b'#').count();
    i += hashes;
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let end: Vec<u8> = std::iter::once(b'"').chain(std::iter::repeat_n(b'#', hashes)).collect();
    let rest = &bytes[i + 1..];
    Some(rest.windows(end.len()).position(|w| w == end).map_or(bytes.len(), |n| i + 1 + n + end.len()))
}

/// A regular expression in JavaScript, if it ends on its line.
fn pattern(bytes: &[u8], at: usize) -> Option<usize> {
    let mut in_class = false;
    let mut i = at + 1;
    while let Some(b) = bytes.get(i) {
        match b {
            b'\n' => return None,
            b'\\' => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

// --- functions -----------------------------------------------------------------------------------

static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    // `func (r *Type) Name(`, `fn name<T>(`, `function name(`, `def name(`
    Regex::new(r"\b(?:func(?:[ \t]*\([^()\n]*\))?|fn|fun|function\*?|def)[ \t]+(?:[A-Za-z_][\w.<>?]*\.)?([A-Za-z_$][\w$]*)[ \t]*(?:[<\[][^(){};]{0,200}[>\]][ \t]*)?\(")
        .expect("a valid pattern")
});
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    // `name = function (`, `name: async (`, `const name = (`
    Regex::new(r"([A-Za-z_$][\w$]*)[ \t]*[:=][ \t]*(?:async\b[ \t]*)?(?:function\b[ \t]*\*?[ \t]*(?:[A-Za-z_$][\w$]*)?[ \t]*)?\(")
        .expect("a valid pattern")
});
static METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$~][\w$]*)[ \t]*(?:<[^<>(){};]{0,120}>[ \t]*)?\(").expect("a valid pattern")
});
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!]?)").expect("a valid pattern")
});

/// Words that stand before a bracket without being the name of a function.
const NOT_NAMES: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "function",
    "func",
    "fn",
    "fun",
    "def",
    "new",
    "sizeof",
    "synchronized",
    "using",
    "lock",
    "foreach",
    "match",
    "when",
    "with",
    "super",
    "this",
    "elseif",
    "await",
    "typeof",
    "guard",
    "until",
    "unless",
    "constructor_",
];

fn line_of(starts: &[usize], at: usize) -> usize {
    starts.partition_point(|start| *start <= at)
}

fn braced(style: Style, bare: &str, starts: &[usize]) -> Vec<Function> {
    let bytes = bare.as_bytes();
    let pairs = pairs(bytes);
    let mut found: Vec<Function> = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut add = |name: &str, start: usize, open: usize| {
        let Some(end) = pairs[open] else { return };
        if seen.insert(open) {
            let (first, last) = (line_of(starts, start), line_of(starts, end as usize));
            found.push(Function { name: name.to_owned(), first, last });
        }
    };
    for c in NAMED.captures_iter(bare) {
        let (all, name) = (c.get(0).expect("the whole"), c.get(1).expect("a name"));
        if let Some(open) = body(style, bytes, &pairs, all.end() - 1) {
            add(name.as_str(), all.start(), open);
        }
    }
    if style == Style::JavaScript {
        for c in ASSIGNED.captures_iter(bare) {
            let (all, name) = (c.get(0).expect("the whole"), c.get(1).expect("a name"));
            let Some(close) = pairs[all.end() - 1] else { continue };
            let is_function = all.as_str().contains("function");
            if let Some(open) = after_parameters(bytes, close as usize + 1, !is_function) {
                add(name.as_str(), all.start(), open);
            }
        }
    }
    if matches!(style, Style::C | Style::JavaScript) {
        for c in METHOD.captures_iter(bare) {
            let (all, name) = (c.get(0).expect("the whole"), c.get(1).expect("a name"));
            if NOT_NAMES.contains(&name.as_str()) || word_before(bytes, name.start()) == "new" {
                continue;
            }
            // A call or an annotation follows one of these, a declaration does not.
            let before = bytes[..name.start()].iter().rev().find(|b| !matches!(b, b' ' | b'\t'));
            if before.is_some_and(|b| b"=(.,!&|?+-/:%@".contains(b)) {
                continue;
            }
            let Some(close) = pairs[all.end() - 1] else { continue };
            if let Some(open) = after_parameters(bytes, close as usize + 1, false) {
                add(name.as_str(), all.start(), open);
            }
        }
    }
    found
}

fn word_before(bytes: &[u8], at: usize) -> &str {
    let end = bytes[..at].iter().rposition(|b| !b.is_ascii_whitespace()).map_or(0, |n| n + 1);
    let start = bytes[..end].iter().rposition(|b| !is_word(*b)).map_or(0, |n| n + 1);
    std::str::from_utf8(&bytes[start..end]).unwrap_or_default()
}

/// The `{` that follows a list of parameters after a type, `throws` or `=>`.
fn after_parameters(bytes: &[u8], from: usize, needs_arrow: bool) -> Option<usize> {
    let mut has_arrow = false;
    for (at, b) in bytes.iter().enumerate().skip(from).take(300) {
        match b {
            b'{' => return (has_arrow || !needs_arrow).then_some(at),
            b'=' if bytes.get(at + 1) == Some(&b'>') => has_arrow = true,
            b'>' if has_arrow => {}
            b';' | b'}' | b'=' | b'(' | b')' | b'+' | b'"' => return None,
            _ => {}
        }
    }
    None
}

/// The `{` of the function whose parameters start at `open`.
fn body(style: Style, bytes: &[u8], pairs: &[Option<u32>], open: usize) -> Option<usize> {
    let mut at = pairs[open]? as usize + 1;
    let limit = (at + 2000).min(bytes.len());
    while at < limit {
        match bytes[at] {
            b'(' | b'[' => at = pairs[at]? as usize,
            b';' | b'}' => return None,
            // A type and not the body.
            b'{' if style == Style::Go && matches!(word_before(bytes, at), "interface" | "struct") => {
                at = pairs[at]? as usize;
            }
            b'{' => return Some(at),
            b'\n' if style == Style::Go => return None,
            _ => {}
        }
        at += 1;
    }
    None
}

/// For each opening bracket the place of its closing one.
fn pairs(bytes: &[u8]) -> Vec<Option<u32>> {
    let mut pairs = vec![None; bytes.len()];
    let mut open: Vec<usize> = vec![];
    for (at, b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => open.push(at),
            b')' | b']' | b'}' => {
                let other = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                // One that has no partner is passed over, if the partner is near.
                if let Some(n) = open.iter().rev().take(8).position(|o| bytes[*o] == other) {
                    open.truncate(open.len() - n);
                    pairs[open.pop().expect("found above")] = Some(at as u32);
                }
            }
            _ => {}
        }
    }
    pairs
}

fn indented(style: Style, bare: &str) -> Vec<Function> {
    let width = |line: &str| line.len() - line.trim_start().len();
    let lines: Vec<&str> = bare.split('\n').collect();
    let mut found = vec![];
    for (at, line) in lines.iter().enumerate() {
        let Some(c) = HEADER.captures(line) else { continue };
        let own = c[1].len();
        let mut last = at;
        // The parameters can go on over lines that are indented less, but not without end.
        let mut depth = 0i32;
        for (n, line) in lines.iter().enumerate().skip(at) {
            let is_blank = line.trim().is_empty();
            let is_header = depth > 0 && n < at + 100;
            if n > at && !is_header && !is_blank && width(line) <= own {
                if style == Style::Ruby && line.trim_start().starts_with("end") {
                    last = n;
                }
                break;
            }
            depth += line.bytes().map(|b| i32::from(b == b'(') - i32::from(b == b')')).sum::<i32>();
            if !is_blank {
                last = n;
            }
        }
        found.push(Function { name: c[2].to_owned(), first: at + 1, last: last + 1 });
    }
    found
}

/// The parts of a name in lower case: `readZipFile` gives `read`, `zip`, `file`.
pub fn words(text: &str, mut each: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut start = None;
    let mut lower = String::new();
    for at in 0..=bytes.len() {
        let b = bytes.get(at).copied().unwrap_or(b' ');
        let previous = if at > 0 { bytes[at - 1] } else { b' ' };
        let next = bytes.get(at + 1).copied().unwrap_or(b' ');
        let is_letter = b.is_ascii_alphabetic();
        let is_new_word = b.is_ascii_uppercase()
            && (previous.is_ascii_lowercase()
                || (previous.is_ascii_uppercase() && next.is_ascii_lowercase()));
        if let Some(from) = start
            && (!is_letter || is_new_word)
        {
            if at - from > 1 {
                lower.clear();
                lower.extend(text[from..at].chars().map(|c| c.to_ascii_lowercase()));
                each(&lower);
            }
            start = None;
        }
        if is_letter && start.is_none() {
            start = Some(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn functions(language: &str, text: &str) -> Vec<(String, usize, usize)> {
        let code = Code::read(language, text).expect("a known language");
        code.functions.into_iter().map(|f| (f.name, f.first, f.last)).collect()
    }

    fn check(language: &str, text: &str, expected: &[(&str, usize, usize)]) {
        let expected: Vec<_> = expected.iter().map(|(n, a, b)| ((*n).to_owned(), *a, *b)).collect();
        assert_eq!(functions(language, text), expected, "{language}: {text}");
    }

    #[test]
    fn functions_of_every_language_are_found() {
        check(
            "go",
            "package a\nfunc A(x int) (map[string]interface{}, error) {\n\tif x {\n\t}\n}\n\nfunc (s *S) B(\n\ta string,\n) error {\n\treturn nil\n}\ntype F func(int)\n",
            &[("A", 2, 5), ("B", 7, 11)],
        );
        check(
            "rust",
            "impl<'a> S<'a> {\n    pub fn new<T: Into<String>>(x: T) -> Self\n    where T: Copy {\n        let q = '{';\n    }\n    fn none();\n}\n",
            &[("new", 2, 5)],
        );
        check(
            "java",
            "@Component(a = { b })\nclass A {\n  @Get(\"/\") public Map<String, X> read(InputStream in) throws IOException {\n    if (a) { b(c); }\n    Runnable r = new Runnable() { public void run() { x(); } };\n  }\n  int f(int a);\n}\n",
            &[("read", 3, 6), ("run", 5, 5)],
        );
        check(
            "javascript",
            "const a = async (x) => {\n  if (x) { y(); }\n};\nexports.b = function (q) {\n};\nclass C {\n  static d(e) {\n    return e.map(f => f);\n  }\n}\nfunction g() { return /[/{]/; }\n",
            &[("a", 1, 3), ("b", 4, 5), ("d", 7, 9), ("g", 11, 11)],
        );
        check(
            "python",
            "def a(\n    b,\n):\n    \"\"\"def no(): pass\"\"\"\n    def c():\n        return 1\n\n    return c\n\nclass D:\n    async def e(self): return 1\nx = 1\n",
            &[("a", 1, 8), ("c", 5, 6), ("e", 11, 11)],
        );
        check("ruby", "def a?(b)\n  c\nend\nd = 1\n", &[("a?", 1, 3)]);
        check("php", "<?php\nclass A { public function b($c) {\n # {\n return '{'; } }\n", &[("b", 2, 4)]);
        check("c", "static int f(char *p)\n{\n  while (*p) { g(p); }\n}\n#define X(a) a\n", &[("f", 1, 4)]);
    }

    #[test]
    fn comments_and_strings_are_removed() {
        let code = Code::read("go", "a := \"// no\" // yes\nb := `x\n{` /* {\n */ + 'c'").expect("Go");
        assert_eq!(code.lines[0].trim_end(), "a := \"// no\"");
        assert_eq!(code.bare[0].trim_end(), "a := \"     \"");
        assert!(!code.bare.concat().contains('{'), "{:?}", code.bare);
        assert_eq!(code.lines.len(), 4);
    }

    #[test]
    fn owners_are_the_innermost() {
        let code =
            Code::read("python", "def a():\n    def b():\n        pass\n    b()\nc()").expect("Python");
        assert_eq!(code.owners(), [Some(0), Some(1), Some(1), Some(0), None]);
    }

    #[test]
    fn hostile_text_ends_in_time() {
        let started = std::time::Instant::now();
        for language in ["go", "rust", "java", "javascript", "python", "ruby", "php", "c"] {
            for part in [
                "{", "}", "(", ")", "'", "\"", "`", "/*", "é'", "def a(\n", "f(", "=(", "r#\"", "\\", "fn a<",
            ] {
                Code::read(language, &part.repeat(200_000 / part.len()));
            }
        }
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    #[test]
    fn names_have_parts() {
        let parts = |text: &str| {
            let mut all = vec![];
            words(text, |w| all.push(w.to_owned()));
            all.join(" ")
        };
        assert_eq!(parts("readZipFile HTTPServer_new x2 é-id"), "read zip file http server new id");
    }
}
