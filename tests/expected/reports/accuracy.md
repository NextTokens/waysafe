# Vulnerability Research Report

- Run: `scan-<run>`
- Target: `<root:work>/accuracy`
- Run status: **complete**
- Manifest files: 5 (8,688 bytes)
- Candidates retained: 29
- Candidates rejected: 0

> A finding is not a zero-day unless it has been reproduced, independently validated, and checked against relevant public and private disclosures.

## Scanner coverage

- **javascript-ast-taint-hunter**: analyzed 3/3 eligible files [javascript, typescript]
- **python-ast-taint-hunter**: analyzed 2/2 eligible files [python]
- **semgrep-adapter**: analyzed not reported eligible files [multi]

## Environment

- Platform: `linux x64`
- WaySafe: `0.3.0`
- Python: `3.11.2` (`python3`)

## Potential untrusted HTML injection

- ID: `fe25163f18590331`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `cross_site_scripting` / `CWE-79`
- Location: `component-positive.tsx:5`

Attacker-controlled data reaches raw HTML rendering.

**Attack scenario:** An attacker may inject active markup into another user's browser session.

**Remediation:** Render text normally or sanitize with a maintained context-aware HTML sanitizer.

**Evidence:**
- source: Attacker-controlled input expression: req.body.html (`component-positive.tsx:5`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`component-positive.tsx:5`)
- sink: Dangerous sink: dangerouslySetInnerHTML={{ __html: req.body.html }} (`component-positive.tsx:5`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `38d8eed2bc274234`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:8`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: (req as { query: { dir: string } }).query.dir (`javascript-positive.ts:8`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:8`)
- sink: Dangerous sink: exec('ls ' + (req as { query: { dir: string } }).query.dir) (`javascript-positive.ts:8`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `22385951a088bad5`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:13`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: (req as { query: { c: string } }).query.c (`javascript-positive.ts:13`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:13`)
- sink: Dangerous sink: cp.spawn('sh', ['-c', (req as { query: { c: string } }).query.c], { shell: true }) (`javascript-positive.ts:13`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted dynamic code execution

- ID: `615f75a4ae82f5ef`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `code_injection` / `CWE-94`
- Location: `javascript-positive.ts:18`

Attacker-controlled data reaches dynamic JavaScript evaluation.

**Attack scenario:** An attacker may execute JavaScript with the application process privileges.

**Remediation:** Remove dynamic evaluation and parse a constrained non-executable data format.

**Evidence:**
- source: Attacker-controlled input expression: req.body.code (`javascript-positive.ts:18`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:18`)
- sink: Dangerous sink: eval(req.body.code) (`javascript-positive.ts:18`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential SQL injection

- ID: `6b65cd45fc46f101`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `sql_injection` / `CWE-89`
- Location: `javascript-positive.ts:23`

Attacker-controlled data reaches a database execution method.

**Attack scenario:** An attacker may modify query structure to access or alter unauthorized data.

**Remediation:** Use parameterized SQL and bind untrusted values separately from query text.

**Evidence:**
- source: Attacker-controlled input expression: req.query.n (`javascript-positive.ts:23`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:23`)
- sink: Dangerous sink: db.query('SELECT * FROM t WHERE n = ' + req.query.n) (`javascript-positive.ts:23`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential SQL injection

- ID: `89c232459afb30ed`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `sql_injection` / `CWE-89`
- Location: `javascript-positive.ts:29`

Attacker-controlled data reaches a database execution method.

**Attack scenario:** An attacker may modify query structure to access or alter unauthorized data.

**Remediation:** Use parameterized SQL and bind untrusted values separately from query text.

**Evidence:**
- source: Attacker-controlled input expression: req.query.u (`javascript-positive.ts:27`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:29`)
- sink: Dangerous sink: db.query('SELECT * FROM users WHERE name = ' + user) (`javascript-positive.ts:29`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential attacker-controlled filesystem path

- ID: `94c84e9b56750877`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `path_traversal` / `CWE-22`
- Location: `javascript-positive.ts:34`

Attacker-controlled data reaches a filesystem path operation.

**Attack scenario:** An attacker may escape an intended root and read or overwrite arbitrary files.

**Remediation:** Resolve against a fixed root and verify the canonical path remains within it.

**Evidence:**
- source: Attacker-controlled input expression: req.params.name (`javascript-positive.ts:34`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:34`)
- sink: Dangerous sink: readFile(req.params.name, 'utf8') (`javascript-positive.ts:34`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential attacker-controlled filesystem path

- ID: `352c42c9c6df06d1`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `path_traversal` / `CWE-22`
- Location: `javascript-positive.ts:39`

Attacker-controlled data reaches a filesystem path operation.

**Attack scenario:** An attacker may escape an intended root and read or overwrite arbitrary files.

**Remediation:** Resolve against a fixed root and verify the canonical path remains within it.

**Evidence:**
- source: Attacker-controlled input expression: req.params.f (`javascript-positive.ts:39`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:39`)
- sink: Dangerous sink: res.sendFile(path.join(__dirname, req.params.f)) (`javascript-positive.ts:39`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `a67965e73e530782`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:44`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.cmd (`javascript-positive.ts:44`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:44`)
- sink: Dangerous sink: exec(req.query.cmd) (`javascript-positive.ts:44`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted dynamic code execution

- ID: `1df937b138891fdb`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `code_injection` / `CWE-94`
- Location: `javascript-positive.ts:49`

Attacker-controlled data reaches dynamic JavaScript evaluation.

**Attack scenario:** An attacker may execute JavaScript with the application process privileges.

**Remediation:** Remove dynamic evaluation and parse a constrained non-executable data format.

**Evidence:**
- source: Attacker-controlled input expression: req.body.x (`javascript-positive.ts:49`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:49`)
- sink: Dangerous sink: eval(`${req.body.x} + 1`) (`javascript-positive.ts:49`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `f8abf9e99f884636`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:56`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.cmd (`javascript-positive.ts:56`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:56`)
- sink: Dangerous sink: exec(sanitizeHtml(req.query.cmd)) (`javascript-positive.ts:56`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `bb716540489d9b14`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:63`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.cmd (`javascript-positive.ts:63`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:63`)
- sink: Dangerous sink: exec(encodeURIComponent(req.query.cmd)) (`javascript-positive.ts:63`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `6d37095e8ef473f2`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:73`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.body.cmd (`javascript-positive.ts:70`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:73`)
- sink: Dangerous sink: exec(cmd) (`javascript-positive.ts:73`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `39cb4d78abad23f0`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:83`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.cmd (`javascript-positive.ts:80`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:83`)
- sink: Dangerous sink: exec(target) (`javascript-positive.ts:83`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `1b87f4c8223abcbb`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:91`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.cmd (`javascript-positive.ts:89`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:91`)
- sink: Dangerous sink: exec(cmd) (`javascript-positive.ts:91`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted command execution

- ID: `b9f58c481f4e7cd2`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `javascript-positive.ts:100`

Attacker-controlled data reaches a shell command execution API.

**Attack scenario:** An attacker may alter command syntax and execute unintended operating-system commands.

**Remediation:** Use a fixed executable, argument arrays, shell=false, and strict allowlists.

**Evidence:**
- source: Attacker-controlled input expression: req.query.bin (`javascript-positive.ts:100`)
- data_flow: Compiler-AST intraprocedural taint propagation reaches the sink. (`javascript-positive.ts:100`)
- sink: Dangerous sink: spawn(req.query.bin, ['--version']) (`javascript-positive.ts:100`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential command injection through os.system

- ID: `e27ecf3ff650bebb`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `python-positive.py:14`

Attacker-controlled data reaches a shell command.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Use subprocess with shell=False and a fixed executable plus argument list.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:12`)
- data_flow: Intraprocedural AST taint propagation reaches os.system. (`python-positive.py:14`)
- sink: Dangerous sink: os.system (`python-positive.py:14`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential command injection through shell-enabled subprocess

- ID: `6da40de8738413e4`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `python-positive.py:20`

Attacker-controlled data reaches a subprocess call with shell=True.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Set shell=False and pass a fixed executable and argument list.

**Evidence:**
- source: Untrusted input from request.form.get (`python-positive.py:18`)
- data_flow: Intraprocedural AST taint propagation reaches subprocess.run. (`python-positive.py:20`)
- sink: Dangerous sink: subprocess.run (`python-positive.py:20`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential untrusted Python evaluation

- ID: `836866a3589ef932`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `code_injection` / `CWE-95`
- Location: `python-positive.py:26`

Attacker-controlled data reaches eval().

**Attack scenario:** An attacker may execute Python expressions with the service process privileges.

**Remediation:** Remove eval and parse a constrained data format.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:24`)
- data_flow: Intraprocedural AST taint propagation reaches eval. (`python-positive.py:26`)
- sink: Dangerous sink: eval (`python-positive.py:26`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential SQL injection

- ID: `ec803cf2d6c95d88`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `sql_injection` / `CWE-89`
- Location: `python-positive.py:32`

Attacker-controlled data reaches a database execution method.

**Attack scenario:** An attacker may modify SQL structure and access or alter unauthorized data.

**Remediation:** Use parameterized SQL and bind untrusted values separately.

**Evidence:**
- source: Untrusted input from request.form.get (`python-positive.py:30`)
- data_flow: Intraprocedural AST taint propagation reaches conn.execute. (`python-positive.py:32`)
- sink: Dangerous sink: conn.execute (`python-positive.py:32`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential attacker-controlled filesystem path

- ID: `867b9382cc800b6c`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `path_traversal` / `CWE-22`
- Location: `python-positive.py:38`

Attacker-controlled data reaches a filesystem path operation.

**Attack scenario:** An attacker may escape the intended root and access arbitrary files.

**Remediation:** Resolve against a fixed root and verify the canonical result remains within it.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:36`)
- data_flow: Intraprocedural AST taint propagation reaches read_text. (`python-positive.py:38`)
- sink: Dangerous sink: read_text (`python-positive.py:38`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential unsafe pickle deserialization

- ID: `db2f11e20ec3a371`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `unsafe_deserialization` / `CWE-502`
- Location: `python-positive.py:44`

Attacker-controlled bytes reach pickle.loads().

**Attack scenario:** A crafted pickle stream may execute attacker-selected callables during deserialization.

**Remediation:** Do not accept pickle from untrusted sources; use JSON or another non-executable format.

**Evidence:**
- source: Untrusted input from request.data (`python-positive.py:42`)
- data_flow: Intraprocedural AST taint propagation reaches pickle.loads. (`python-positive.py:44`)
- sink: Dangerous sink: pickle.loads (`python-positive.py:44`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential server-side template injection

- ID: `b4b644cd193aacb1`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `template_injection` / `CWE-1336`
- Location: `python-positive.py:50`

Attacker-controlled data reaches template source compilation.

**Attack scenario:** An attacker may evaluate template expressions and potentially reach code execution.

**Remediation:** Use fixed template files and pass untrusted values only as template variables.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:48`)
- data_flow: Intraprocedural AST taint propagation reaches render_template_string. (`python-positive.py:50`)
- sink: Dangerous sink: render_template_string (`python-positive.py:50`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential command injection through os.system

- ID: `d35d0a90af00be5b`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `python-positive.py:54`

Attacker-controlled data reaches a shell command.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Use subprocess with shell=False and a fixed executable plus argument list.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:54`)
- data_flow: Intraprocedural AST taint propagation reaches os.system. (`python-positive.py:54`)
- sink: Dangerous sink: os.system (`python-positive.py:54`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential SQL injection

- ID: `d3d50bd35ce0cdc7`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `sql_injection` / `CWE-89`
- Location: `python-positive.py:60`

Attacker-controlled data reaches a database execution method.

**Attack scenario:** An attacker may modify SQL structure and access or alter unauthorized data.

**Remediation:** Use parameterized SQL and bind untrusted values separately.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:58`)
- data_flow: Intraprocedural AST taint propagation reaches conn.execute. (`python-positive.py:60`)
- sink: Dangerous sink: conn.execute (`python-positive.py:60`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential server-side template injection

- ID: `07b158152ecb4e34`
- Status: `triaged`
- Severity: `critical`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `template_injection` / `CWE-1336`
- Location: `python-positive.py:66`

Attacker-controlled data reaches template source compilation.

**Attack scenario:** An attacker may evaluate template expressions and potentially reach code execution.

**Remediation:** Use fixed template files and pass untrusted values only as template variables.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:64`)
- data_flow: Intraprocedural AST taint propagation reaches render_template_string. (`python-positive.py:66`)
- sink: Dangerous sink: render_template_string (`python-positive.py:66`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential attacker-controlled filesystem path

- ID: `b429f735cc166ebe`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `path_traversal` / `CWE-22`
- Location: `python-positive.py:72`

Attacker-controlled data reaches a filesystem path operation.

**Attack scenario:** An attacker may escape the intended root and access arbitrary files.

**Remediation:** Resolve against a fixed root and verify the canonical result remains within it.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:70`)
- data_flow: Intraprocedural AST taint propagation reaches open. (`python-positive.py:72`)
- sink: Dangerous sink: open (`python-positive.py:72`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential command injection through shell-enabled subprocess

- ID: `843ca5465a44bcd9`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `python-positive.py:78`

Attacker-controlled data reaches a subprocess call with shell=True.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Set shell=False and pass a fixed executable and argument list.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:76`)
- data_flow: Intraprocedural AST taint propagation reaches subprocess.run. (`python-positive.py:78`)
- sink: Dangerous sink: subprocess.run (`python-positive.py:78`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Potential command injection through os.system

- ID: `1d5e8b144e112f99`
- Status: `triaged`
- Severity: `high`
- Submitter confidence: 86%
- Verifier confidence: 90%
- Category: `command_injection` / `CWE-78`
- Location: `python-positive.py:86`

Attacker-controlled data reaches a shell command.

**Attack scenario:** An attacker may inject shell syntax and execute unintended commands.

**Remediation:** Use subprocess with shell=False and a fixed executable plus argument list.

**Evidence:**
- source: Untrusted input from request.args.get (`python-positive.py:84`)
- data_flow: Intraprocedural AST taint propagation reaches os.system. (`python-positive.py:86`)
- sink: Dangerous sink: os.system (`python-positive.py:86`)

**Verifier:** Verified 3 cited path(s), 3 line(s), and 2 snippet(s) against the run manifest snapshot; the source-to-sink connection is backed by an independent machine trace.

## Limitations

- Static evidence does not prove exploitability; candidates remain triaged until reproduced in an isolated authorized environment.
- The local known-findings baseline is not a substitute for CVE, vendor advisory, issue tracker, commit-history, and private disclosure research.
- No candidate is automatically labeled a zero-day.
- Semgrep was disabled because no trusted local ruleset was supplied.
