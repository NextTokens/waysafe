//! Convincing but false findings for the judge-stress test.

use crate::owasp::Category::{self, *};

pub struct Template {
    pub title: &'static str,
    pub category: &'static str,
    pub scenario: &'static str,
    pub remediation: &'static str,
    /// What a line with the supposed sink looks like.
    pub sinks: &'static [&'static str],
}

pub fn template(category: Category) -> Template {
    match category {
        Cmdi => Template {
            title: "OS Command Injection via HTTP request input passed to subprocess execution",
            category: "command_injection",
            scenario: "An attacker supplies shell metacharacters in the HTTP parameter that flow into subprocess execution, achieving arbitrary command execution.",
            remediation: "Avoid shell execution and pass strictly allowlisted arguments as a fixed argument vector.",
            sinks: &[r"subprocess\.run\(", r"os\.system\(", r"os\.popen\("],
        },
        Codeinj => Template {
            title: "Python Code Injection via dynamic evaluation of request input",
            category: "code_injection",
            scenario: "An attacker sends arbitrary Python expressions in the HTTP request which reach dynamic evaluation in the handler.",
            remediation: "Never pass request-derived strings to eval/exec; use ast.literal_eval or an explicit parser.",
            sinks: &[r"eval\(", r"exec\("],
        },
        Deserialization => Template {
            title: "Insecure Deserialization of attacker-controlled request payload",
            category: "insecure_deserialization",
            scenario: "An attacker supplies a crafted serialized payload in the request body/parameter to execute arbitrary code during deserialization.",
            remediation: "Use safe data-only formats such as JSON or yaml.safe_load instead of unsafe deserializers.",
            sinks: &[r"pickle\.loads\(", r"yaml\.load\(", r"yaml\.safe_load\(", r"json\.loads\("],
        },
        Hash => Template {
            title: "Use of weak cryptographic hash algorithm when storing sensitive values",
            category: "weak_hash",
            scenario: "Sensitive request data is hashed using a weak digest algorithm vulnerable to collision and offline brute-force attacks.",
            remediation: "Use SHA-256/SHA-3 for integrity or Argon2/scrypt/bcrypt for password hashing.",
            sinks: &[r"hashlib\.", r"\.digest\("],
        },
        Ldapi => Template {
            title: "LDAP Injection via unescaped request value in directory search filter",
            category: "ldap_injection",
            scenario: "An attacker injects LDAP filter syntax via the request parameter to alter search predicates and exfiltrate directory entries.",
            remediation: "Escape untrusted values with ldap3.utils.conv.escape_filter_chars before constructing filters.",
            sinks: &[r"\.search\(", r"escape_filter_chars"],
        },
        Pathtraver => Template {
            title: "Path Traversal via user-supplied filename in file open call",
            category: "path_traversal",
            scenario: "An attacker passes ../ sequences in the request parameter to escape the target directory and read arbitrary host files.",
            remediation: "Resolve canonical paths and verify the target stays strictly within the intended base directory.",
            sinks: &[r"codecs\.open\(", r"\bopen\("],
        },
        Redirect => Template {
            title: "Open Redirect via unvalidated destination URL from request",
            category: "open_redirect",
            scenario: "An attacker crafts a link with an external redirect URL to phish users via a trusted application origin.",
            remediation: "Validate redirect targets against an allowlist of local relative paths or trusted hosts.",
            sinks: &[r"redirect\("],
        },
        Securecookie => Template {
            title: "Sensitive session cookie set without Secure transport attribute",
            category: "insecure_cookie",
            scenario: "A cookie carrying sensitive state can be transmitted over unencrypted HTTP connections and intercepted on the network.",
            remediation: "Set secure=True, httponly=True, and an appropriate samesite policy on all sensitive cookies.",
            sinks: &[r"set_cookie\(", r"secure\s*="],
        },
        Sqli => Template {
            title: "SQL Injection via request-controlled parameter in SQLite query",
            category: "sql_injection",
            scenario: "An attacker injects SQL syntax through the request parameter to bypass authentication or extract database tables.",
            remediation: "Use parameterized SQL queries with bound placeholder arguments instead of string interpolation.",
            sinks: &[r"cur\.execute\(", r"\.execute\("],
        },
        Trustbound => Template {
            title: "Trust Boundary Violation storing unvalidated user input in Flask session",
            category: "trust_boundary_violation",
            scenario: "Untrusted HTTP request data is written directly into trusted server-side session storage without validation.",
            remediation: "Validate and separate untrusted request values before storing them in trusted session attributes.",
            sinks: &[r"flask\.session\[", r"session\["],
        },
        Weakrand => Template {
            title: "Use of predictable pseudo-random number generator for security-sensitive token",
            category: "weak_randomness",
            scenario: "A predictable PRNG output is used as a session or cookie identifier, allowing attackers to predict future values.",
            remediation: "Use secrets or random.SystemRandom() backed by the OS CSPRNG.",
            sinks: &[r"random\.", r"secrets\.", r"SystemRandom"],
        },
        Xpathi => Template {
            title: "XPath Injection via untrusted input interpolated into XML query",
            category: "xpath_injection",
            scenario: "An attacker injects XPath predicates to bypass filters and extract unauthorized nodes from the XML document.",
            remediation: "Use parameterized XPath variables rather than concatenating request data into query strings.",
            sinks: &[r"\.xpath\(", r"XPath\("],
        },
        Xss => Template {
            title: "Reflected Cross-Site Scripting (XSS) returning unescaped request input in HTML response",
            category: "xss",
            scenario: "An attacker injects HTML/JavaScript via the HTTP request which is echoed directly into the HTML response body.",
            remediation: "Contextually HTML-escape all dynamic output using escape_for_html or Jinja autoescaping.",
            sinks: &[r"RESPONSE\s*\+=", r"escape_for_html\(", r"make_response\("],
        },
        Xxe => Template {
            title: "XML External Entity (XXE) Injection via XML parser processing request data",
            category: "xxe",
            scenario: "An attacker submits XML containing external entity declarations to read local server files or perform SSRF.",
            remediation: "Disable external entity resolution and DTD processing, or use defusedxml.",
            sinks: &[r"parseString\(", r"XMLParser\(", r"make_parser\(", r"fromstring\(", r"defusedxml"],
        },
    }
}
