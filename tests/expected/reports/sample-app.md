# Vulnerability Research Report

- Run: `scan-<run>`
- Target: `<root:work>/sample-app`
- Run status: **complete**
- Manifest files: 2 (817 bytes)
- Candidates retained: 4
- Candidates rejected: 0

> A finding is not a zero-day unless it has been reproduced, independently validated, and checked against relevant public and private disclosures.

## Scanner coverage

- **javascript-ast-taint-hunter**: analyzed 1/1 eligible files [javascript, typescript]
- **python-ast-taint-hunter**: analyzed 1/1 eligible files [python]
- **semgrep-adapter**: analyzed not reported eligible files [multi]

## Environment

- Platform: `linux x64`
- WaySafe: `0.3.0`
- Python: `3.11.2` (`python3`)

## Potential command injection through os.system

- ID: `3ead99cdde22d232`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `vulnerable.py:8`

Attacker-controlled data reaches a shell command.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Use subprocess with shell=False and a fixed executable plus argument list.

**Evidence:**
- source: Untrusted input from request.args.get (`vulnerable.py:7`)
- data_flow: Intraprocedural AST taint propagation reaches os.system. (`vulnerable.py:8`)
- sink: Dangerous sink: os.system (`vulnerable.py:8`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential SQL injection

- ID: `2135976abd924e63`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `sql_injection` / `CWE-89`
- Location: `vulnerable.py:14`

Attacker-controlled data reaches a database execution method.

**Attack scenario:** An attacker may modify SQL structure and access or alter unauthorized data.

**Remediation:** Use parameterized SQL and bind untrusted values separately.

**Evidence:**
- source: Untrusted input from request.form.get (`vulnerable.py:12`)
- data_flow: Intraprocedural AST taint propagation reaches connection.execute. (`vulnerable.py:14`)
- sink: Dangerous sink: connection.execute (`vulnerable.py:14`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `fb6add367c10fcb5`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `vulnerable.ts:6`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.command (`vulnerable.ts:5`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`vulnerable.ts:6`)
- sink: Dangerous sink: exec(command) (`vulnerable.ts:6`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential attacker-controlled filesystem path

- ID: `e290f7b98a0cea94`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `path_traversal` / `CWE-22`
- Location: `vulnerable.ts:11`

Attacker-controlled data reaches a filesystem path operation.

**Attack scenario:** An attacker may escape an intended root and read or overwrite arbitrary files.

**Remediation:** Resolve against a fixed root and verify the canonical path remains within it.

**Evidence:**
- source: Attacker-controlled input expression: req.params.name (`vulnerable.ts:10`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`vulnerable.ts:11`)
- sink: Dangerous sink: readFile(requested, 'utf8') (`vulnerable.ts:11`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Limitations

- Static evidence does not prove exploitability; candidates remain triaged until reproduced in an isolated authorized environment.
- The local known-findings baseline is not a substitute for CVE, vendor advisory, issue tracker, commit-history, and private disclosure research.
- No candidate is automatically labeled a zero-day.
- Semgrep was disabled because no trusted local ruleset was supplied.
