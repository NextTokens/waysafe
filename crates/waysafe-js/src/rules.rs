//! What is attacker-controlled, what makes it safe and where it is dangerous.

use waysafe_core::types::Severity;

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub cwe: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub attack_scenario: &'static str,
    pub remediation: &'static str,
}

pub static COMMAND: Rule = Rule {
    id: "command-execution",
    title: "Potential untrusted command execution",
    category: "command_injection",
    cwe: "CWE-78",
    severity: Severity::High,
    description: "Attacker-controlled data reaches a shell command execution API.",
    attack_scenario: "An attacker may alter command syntax and execute unintended operating-system commands.",
    remediation: "Use a fixed executable, argument arrays, shell=false, and strict allowlists.",
};

pub static CODE: Rule = Rule {
    id: "dynamic-code",
    title: "Potential untrusted dynamic code execution",
    category: "code_injection",
    cwe: "CWE-94",
    severity: Severity::Critical,
    description: "Attacker-controlled data reaches dynamic JavaScript evaluation.",
    attack_scenario: "An attacker may execute JavaScript with the application process privileges.",
    remediation: "Remove dynamic evaluation and parse a constrained non-executable data format.",
};

pub static SQL: Rule = Rule {
    id: "sql-execution",
    title: "Potential SQL injection",
    category: "sql_injection",
    cwe: "CWE-89",
    severity: Severity::High,
    description: "Attacker-controlled data reaches a database execution method.",
    attack_scenario: "An attacker may modify query structure to access or alter unauthorized data.",
    remediation: "Use parameterized SQL and bind untrusted values separately from query text.",
};

pub static PATH: Rule = Rule {
    id: "filesystem-path",
    title: "Potential attacker-controlled filesystem path",
    category: "path_traversal",
    cwe: "CWE-22",
    severity: Severity::High,
    description: "Attacker-controlled data reaches a filesystem path operation.",
    attack_scenario: "An attacker may escape an intended root and read or overwrite arbitrary files.",
    remediation: "Resolve against a fixed root and verify the canonical path remains within it.",
};

pub static HTML: Rule = Rule {
    id: "unsafe-html",
    title: "Potential untrusted HTML injection",
    category: "cross_site_scripting",
    cwe: "CWE-79",
    severity: Severity::High,
    description: "Attacker-controlled data reaches raw HTML rendering.",
    attack_scenario: "An attacker may inject active markup into another user's browser session.",
    remediation: "Render text normally or sanitize with a maintained context-aware HTML sanitizer.",
};

const SOURCE_CHAINS: &[&[&str]] = &[
    &["req", "query"],
    &["req", "body"],
    &["req", "params"],
    &["req", "headers"],
    &["req", "cookies"],
    &["req", "files"],
    &["request", "query"],
    &["request", "body"],
    &["request", "params"],
    &["request", "headers"],
    &["request", "cookies"],
    &["request", "payload"],
    &["request", "search"],
    &["ctx", "query"],
    &["ctx", "body"],
    &["ctx", "params"],
    &["ctx", "headers"],
    &["ctx", "cookies"],
    &["ctx", "request", "query"],
    &["ctx", "request", "body"],
    &["ctx", "request", "headers"],
    &["process", "argv"],
];

const SOURCE_CALLS: &[&[&str]] = &[
    &["request", "json"],
    &["request", "text"],
    &["request", "formData"],
    &["request", "arrayBuffer"],
    &["req", "json"],
    &["req", "text"],
    &["req", "formData"],
    &["req", "get"],
    &["request", "get"],
    &["ctx", "get"],
    &["req", "request", "get"],
    &["request", "request", "get"],
    &["ctx", "request", "get"],
];

/// A property of a request object, such as `req.query.id`. Text in strings and comments
/// has no dotted name, so it is never a source.
pub fn is_source_chain(name: &[&str]) -> bool {
    SOURCE_CHAINS.iter().any(|root| name.starts_with(root))
}

/// A call that reads input, such as `url.searchParams.get(…)`.
pub fn is_source_call(name: &[&str]) -> bool {
    SOURCE_CALLS.contains(&name) || matches!(name, [.., "searchParams", "get"] | [.., "param" | "header"])
}

/// A number is safe everywhere.
pub const NUMERIC_SANITIZERS: &[&str] = &["parseInt", "parseFloat", "Number"];

/// These make text safe to show as HTML, but not to use in a command, query or path.
pub const MARKUP_SANITIZERS: &[&str] =
    &["encodeURI", "encodeURIComponent", "escape", "sanitize", "sanitizeHtml", "sanitizeUrl", "xss"];

/// What `x` may be in `x.method(…)`. It separates `child_process.exec` from
/// `RegExp.prototype.exec` and `db.query` from `cache.query`.
#[derive(Clone, Copy)]
enum Receiver {
    Command,
    Sql,
    Path,
}

impl Receiver {
    fn accepts(self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        match self {
            Self::Command => {
                name.starts_with("cp")
                    || name.ends_with("cp")
                    || ["child", "execa", "shell", "spawn", "proc"].iter().any(|part| name.contains(part))
            }
            Self::Sql => matches!(
                name.as_str(),
                "db" | "database"
                    | "conn"
                    | "connection"
                    | "client"
                    | "pool"
                    | "cursor"
                    | "sequelize"
                    | "knex"
                    | "prisma"
                    | "tx"
                    | "session"
                    | "mongo"
                    | "sqlite"
                    | "mysql"
                    | "pg"
            ),
            Self::Path => {
                matches!(name.as_str(), "fs" | "fsp" | "fspromises" | "fspromise" | "res" | "response")
            }
        }
    }
}

/// Which arguments of a sink are dangerous.
#[derive(Clone, Copy, PartialEq)]
pub enum Arguments {
    All,
    First,
    /// All, but only if an option says `shell: true`.
    AllInShell,
}

type Sink = (&'static Rule, &'static [Arguments]);

const ALL: &[Arguments] = &[Arguments::All];
const FIRST: &[Arguments] = &[Arguments::First];
const PROGRAM: &[Arguments] = &[Arguments::AllInShell, Arguments::First];

/// `name(…)`, taken to be the well-known function of that name.
pub fn function_sink(name: &str) -> Option<Sink> {
    Some(match name {
        "exec" | "execSync" => (&COMMAND, ALL),
        "spawn" | "spawnSync" | "execFile" | "execFileSync" => (&COMMAND, PROGRAM),
        "fork" => (&COMMAND, FIRST),
        "eval" | "Function" => (&CODE, ALL),
        "readFile" | "readFileSync" | "writeFile" | "writeFileSync" | "appendFile" | "appendFileSync"
        | "createReadStream" | "createWriteStream" | "sendFile" => (&PATH, ALL),
        _ => return None,
    })
}

/// `receiver.name(…)`.
pub fn method_sink(receiver: &str, name: &str) -> Option<Sink> {
    let (kind, sink) = match name {
        "query" | "execute" | "raw" => (Receiver::Sql, (&SQL, FIRST)),
        "unlink" | "rename" => (Receiver::Path, (&PATH, ALL)),
        "eval" | "Function" => return None,
        _ => {
            let sink = function_sink(name)?;
            (if sink.0.id == PATH.id { Receiver::Path } else { Receiver::Command }, sink)
        }
    };
    kind.accepts(receiver).then_some(sink)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_on_whole_parts() {
        let parts = |name: &'static str| name.split('.').collect::<Vec<_>>();
        for source in ["req.query", "req.query.id", "ctx.request.body.x", "process.argv"] {
            assert!(is_source_chain(&parts(source)), "{source}");
        }
        for other in ["req.queryX", "myreq.query", "req", "a.req.query"] {
            assert!(!is_source_chain(&parts(other)), "{other}");
        }
        for source in ["param", "c.req.param", "url.searchParams.get", "ctx.request.get", "req.json"] {
            assert!(is_source_call(&parts(source)), "{source}");
        }
        for other in ["myparam", "map.get", "a.req.json"] {
            assert!(!is_source_call(&parts(other)), "{other}");
        }
        assert!(!is_source_chain(&[]) && !is_source_call(&[]));
    }

    #[test]
    fn receivers_ignore_case_but_not_other_letters() {
        assert!(method_sink("child_process", "exec").is_some() && method_sink("myCP", "exec").is_some());
        assert!(method_sink("cpu", "exec").is_some() && method_sink("regex", "exec").is_none());
        assert!(method_sink("DB", "query").is_some() && method_sink("dbx", "query").is_none());
        // U+017F is a kind of `s`, but JavaScript patterns do not treat it as one.
        assert!(method_sink("re\u{17f}", "sendFile").is_none());
        assert!(method_sink("child", "eval").is_none());
    }
}
