# WaySafe

[Website](https://nexttokens.github.io/waysafe/) · [Demo](https://nexttokens.github.io/waysafe/demo/) · [GitHub Action](#in-github-actions)

WaySafe looks for vulnerabilities in source code that you are allowed to analyse, and reports only what it can back with evidence. It is one program, written in Rust.

A finding is a **candidate** until its evidence was checked: every file, line and snippet it cites must match a SHA-256 snapshot taken at the start. Nothing is called validated on the word of a person, a model or a reproducer, and nothing is called a zero-day by a scanner or a model.

## Install

Download WaySafe for [Windows](https://github.com/NextTokens/waysafe/releases/latest/download/waysafe-windows-x64.zip) or [Linux](https://github.com/NextTokens/waysafe/releases/latest/download/waysafe-linux-x64.tar.gz) (64 bit, Intel or AMD). On a Mac, use the terminal.

- **Windows:** extract the zip file, open the new folder and double-click *Start WaySafe*. Windows may warn you, because the program is not signed yet.
- **Linux:** `tar xzf waysafe-linux-x64.tar.gz`, then `waysafe/waysafe ui`. It runs on old and new systems.
- **Mac:** the first command gets WaySafe, for Apple's chips and for Intel. The second one starts it.

  ```bash
  curl -fL https://github.com/NextTokens/waysafe/releases/latest/download/waysafe-macos.tar.gz | tar xz
  waysafe/waysafe ui
  ```

  Do not download it with a browser: macOS blocks what comes from there and is not signed with an Apple account.

`python3` (on Windows `py`) is needed only to scan Python files without a model; without it such a run is reported as partial.

GitHub builds the downloads from this source code. To check that a file comes from there: `gh attestation verify waysafe-linux-x64.tar.gz --repo NextTokens/waysafe` (`gh` 2.49 or newer).

To build WaySafe yourself, install [`rustup`](https://rustup.rs). It gets the right version of Rust from `rust-toolchain.toml`.

```bash
cargo build --release --locked      # target/release/waysafe
```

## In GitHub Actions

An AI model reads the files that a pull request changes, or the whole project once a week. The findings are shown under *Security*, and next to the changed lines.

```yaml
name: WaySafe
on:
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: "17 5 * * 1"
permissions:
  contents: read
  security-events: write
jobs:
  waysafe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: NextTokens/waysafe@v0.8.0
        with:
          api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

It needs your own key for an AI service, and sends the code that is read there and nowhere else. The usual model is Claude Haiku 5.5, which costs about 20 cents for a megabyte of code, so about a cent for a pull request. In [a test with 66 Python projects](docs/BENCHMARK_REALVULN.md) it found 68% of the known flaws, and 44% of its reports were right. A better model as a judge takes out most of the wrong ones, and some of the right ones. How to set it up, other services and all settings: [docs/GITHUB_ACTION.md](docs/GITHUB_ACTION.md). If something is wrong, or the AI gives a strange answer, please [open an issue](https://github.com/NextTokens/waysafe/issues).

## The control page

```bash
waysafe ui
```

Opens a page in your browser where you check projects, run tests, follow them, and compare or share the results. It is only reachable on this computer, or with `--lan` also in your own network. See [docs/CONTROL_PAGE.md](docs/CONTROL_PAGE.md).

## Scan without a model

```bash
waysafe scan /path/to/source --output ./reports --sarif
```

JavaScript, TypeScript and Python are supported. `--semgrep-config rules.yml` adds a local Semgrep ruleset, and `--known-findings known.json` marks what you know already. The run status is `complete`, `partial` or `failed`, and the report says why, so an incomplete scan never looks complete.

## Where to look first

```bash
waysafe map /path/to/source --cwe CWE-22
```

Orders files and functions by how likely they hold this kind of weakness, in all main languages, without a model. It is a starting point for a review, not a finding. How good it is: [docs/RANKING.md](docs/RANKING.md).

## Research with a model

```bash
export OPENAI_API_KEY=...
waysafe research /path/to/source --provider openai --model <model> --judge --sarif
```

| Provider | Key |
|---|---|
| `openai`, `openai-compatible` (OpenRouter, vLLM, Ollama, …) | `OPENAI_API_KEY` |
| `anthropic`, `anthropic-compatible` | `ANTHROPIC_API_KEY`, and `ANTHROPIC_WORKSPACE_ID` if the key is for a whole organization |
| `gemini` | `GEMINI_API_KEY` |

**Excerpts of your source code are sent to that service.** The destination is printed before anything is sent, and proxy variables are ignored. A model on this computer needs no key: `--provider openai-compatible --base-url http://localhost:8000/v1 --allow-insecure-http-base-url`.

WaySafe sets no limit for the length of an answer, because one that is cut off costs the same and says nothing. What a model thinks before it answers is paid for as well, and is often most of the price: `--reasoning low` (or `medium`, `high`) sets how much. Without it the service decides.

With `--review 15` WaySafe does the searching itself: it puts all files in order ([docs/RANKING.md](docs/RANKING.md)), lets the model choose 15 of the most likely ones, and asks about each one in a new conversation, with the code it needs. The model needs no tools, so a smaller one can be enough. All findings are then compared, and `--judge` checks the first ones. `--cwe CWE-22,CWE-89` says what to look for.

```bash
waysafe research /path/to/source --provider anthropic --model <model> --review 15 --cwe CWE-22 --judge
```

To look for flaws that nobody has reported yet, add `--hunt`. Each file then gets two questions: one follows the values from outside, the other starts from the protection that is there and looks for the place it does not reach. The lines about security in the project's change log go along as a hint, because many new flaws are an old one in another place. `waysafe known owner/name -o known.json` asks GitHub for the published ones, and `--earlier-flaws known.json` adds them.

```bash
waysafe research /path/to/source --provider anthropic --model <model> --review 15 --hunt --judge
```

For a project with hundreds or thousands of code files, add `--large`. The model then chooses the files for `--review` in rounds, from about twice as many as are reviewed, and the judge checks every finding instead of the first ones. There is no limit of tokens unless you set one with `--max-total-tokens`, which then holds for the judge as well. Answers are kept in the output folder until everything is done: if the run is interrupted or reaches its limit, the same command goes on where it was. The control page shows about what it costs before it starts.

```bash
waysafe research /path/to/source --provider anthropic --model <model> --review 200 --large --hunt --judge
```

For a second opinion, `--recheck report.json` lets another model judge what an earlier run has found, without a new review and without the verdict of the first judge. `--finding <id>` takes only some of them. A finding whose code has changed since is rejected without asking.

```bash
waysafe research /path/to/source --provider openai --model <another model> --recheck reports/<run>.json
```

A judge also rejects flaws that are real. `--second-judge-model` names another model, which looks at everything that the first judge has rejected, left open or not reached. What it confirms is reported too, after what the first judge has confirmed, and the report shows both opinions. `--second-judge-provider` and `--second-judge-base-url` name its service, and its key is `WAYSAFE_SECOND_JUDGE_API_KEY`. With `--recheck report.json --unconfirmed`, a second judge goes on from a report that is there already. It finds more and lets more through: in 26 projects it brought back 2 of 4 lost flaws, and confirmed 72 other findings that nobody has checked ([details](docs/BENCHMARK_FRESH.md#a-second-judge)).

```bash
waysafe research /path/to/source --provider anthropic --model <model> --review 15 --judge --second-judge-provider openai --second-judge-model <another model>
```

Without `--review`, the model can list, read and search files, run the scanners, and submit findings. It cannot change files, run commands, or decide a finding's status. `--judge` lets a second model try to refute each finding; its opinion is advice. `--redact-transcript` keeps source out of the saved transcript.

## Cases and reproduction

```bash
waysafe case create --report ./reports/<run>.json --finding <id> --hypothesis "..."
waysafe case update <case> --status approved --reproducer-command "node repro.js" --expected-effect "..."
waysafe reproduce <case> --environment docker --image node:22-slim
```

Without an outside check, the reproducer runs twice in fresh copies of the snapshot and writes `observation.json` with `{"effectObserved": true, "observed": "..."}`. That is its own word, so the case stays `unproven` for a person to verify. `--environment local-sandbox` runs with your own rights and cannot perform an outside check.

### Comparing a file effect

WaySafe can check whether a run creates a new file with an exact value of 1 to 65,536 bytes. Use a separate scanned script such as `python3 probe.py` or `node repro.js`. Supply a control version of the file containing the operation flagged by the scanner (the sink). For now, the control must change only that quoted line. Keep the control source outside the scanned directory.

```bash
waysafe reproduce <case> --environment isolated \
  --control-file writer.py --control-source /path/to/fixed.py \
  --effect-file observed.txt --effect-text "expected result"
```

`isolated` requires Linux and `bwrap`. It runs with a private network, read-only system binaries and libraries, and a fresh workspace. For Docker, including on Windows and macOS, use `--environment docker --image <image>` with a trusted image already installed locally.

The same command runs twice on the snapshot and once with the control. WaySafe reads the output after each successful exit and ignores the script's `observation.json`. If both original runs match and the file is absent on the control, WaySafe records **Effect observed**. If the control shows the same effect or a run fails, the check fails. Other differences are inconclusive.

**The finding still needs a person to verify it.** A script can create the output itself. A file difference alone cannot establish what caused it or whether there is a security flaw. The case stays `unproven` after an observed effect. `case show` keeps each measurement and the hashes of the inputs in the attempt history. A later run checks the files again. Edited history and old proof receipts cannot grant `validated` status.

## Hosted service

`waysafe serve` lets anyone have one public GitHub repository checked. All settings are in [.env.example](.env.example).

```bash
docker build -t waysafe .
docker run --read-only --tmpfs /tmp -v waysafe:/data -p 3000:3000 --env-file .env -e WAYSAFE_CREATE_STATE=true waysafe
```

Set `WAYSAFE_CREATE_STATE=true` for the first start only. Without it the service refuses to start if its state is missing, so a lost volume does not go unnoticed. Run one instance per volume.

## Benchmarks

`waysafe-bench` runs OWASP BenchmarkPython, Cisco VLoc Bench, RealVuln and Amazon's [Deception Benchmark](docs/BENCHMARK_DECEPTION.md), and scores saved runs again without a model (`waysafe-bench replay`). Results: [OWASP](docs/BENCHMARK_OWASP.md), [VLoc](docs/BENCHMARK_VLOC.md), [new vulnerabilities](docs/BENCHMARK_FRESH.md), [RealVuln](docs/BENCHMARK_REALVULN.md).

## More

- [docs/CONTROL_PAGE.md](docs/CONTROL_PAGE.md): using WaySafe in the browser
- [docs/GITHUB_ACTION.md](docs/GITHUB_ACTION.md): using WaySafe in GitHub Actions
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how it is built
- [STATUS.md](STATUS.md): what works and what comes next
- [SECURITY.md](SECURITY.md): how to report a flaw in WaySafe

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
