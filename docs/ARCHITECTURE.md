# Architecture

| Crate | Contents |
|---|---|
| `waysafe-core` | Types, file inventory and snapshot, evidence check, reports, cases. No network, no processes |
| `waysafe-js` | JavaScript and TypeScript scanner, on the Oxc parser |
| `waysafe-runtime` | Child processes, Python and Semgrep adapters, model services, the model loop, the judge, reproduction |
| `waysafe-server` | The hosted service |
| `waysafe-bench` | Benchmarks and their scores |
| `waysafe-desk` | The control page. Starts the two programs and shows their results |
| `waysafe-cli` | The `waysafe` command |

## A run

1. **Paths.** Network shares, devices and unsafe Windows names are refused by their text, before the file system is touched. Inside WaySafe every path is written with `/`, on Windows too (`paths::plain`).
2. **Snapshot.** The inventory does not follow links. Each file's path, size and SHA-256 go into one manifest. Scanners and model see only these files.
3. **Discovery.** Scanners run side by side. A model gets a fixed list of read-only tools and hard limits on turns, calls, tokens and time. Near a limit it gets a last turn in which it can only submit what it has verified. A single answer has no limit: in a review, no new question is asked when time or tokens are used up, but the answers on their way still count.
4. **Evidence check** (`adjudicate`). A cited file, line or snippet that does not match the snapshot is fabricated: the finding is rejected. If the file has changed since, it stays a candidate. Status, validation and novelty claimed by a model or scanner are discarded.
5. **Judge** (optional). A second model tries to refute the finding. It can only add an opinion. A second judge, which has to be another model, gets the same question about what the first one has not confirmed. What only it confirms comes after what the first one has confirmed (`confirmed_by`), so it can add to a report and take nothing away.
6. **Report.** JSON, Markdown and SARIF, with what was *not* looked at and why.

A finding's identity is its category and the place of its sink, so it is the same in the next run.

## Rules that must hold

- `validated` requires independent proof of the specific finding. No current reproduction sets `Context::is_proven`. A script can create an output even if it never exercises the cited code.
- The optional file check runs the same scanned script twice and then with a control changing only the quoted sink line. The worker reads the file after each successful isolated run. It stores measurements and input hashes on the attempts. Only the three live runs count for the comparison. Loading a case discards proof claims and never follows a saved control path.
- Source code, model output and tool output are data, never instructions.
- Children get a fixed list of environment variables, without keys. At a timeout the whole process group ends.
- Something that failed or was skipped makes the run `partial` or `failed`.
- `unsafe` code is forbidden in this workspace.

## The service

All state is one file, `service-state.json`, replaced in one step and synced. The service refuses to start on a state it cannot read. A request takes its queue place and trial before any slow check, and runs to its end even if the visitor leaves. Public reports are rebuilt without server paths, model names, and error texts of other services.

A trial that failed through our fault is given back once.

## The control page

`waysafe ui` listens on 127.0.0.1 only, with `--lan` on all addresses, where it answers only private ones. The link holds a random key, which becomes a cookie; other names for this computer and requests from other sites are refused. Everything that comes from projects, models and reports is shown as text, never as HTML.

Each scan, review or test is a program of its own (`waysafe`, `waysafe-bench`) with a folder for its results. It gets only the key it needs. Results are read from those folders, so a page can be closed at any time. A test runs with a copy of the program it was started with, because it can only go on with the very same one.

The website shows the same page as a demo. `site/demo.js` answers its questions with the stored answers in `site/demo.json`. After a change of the control page, `tools/site/site.py demo <waysafe>` makes them again: the real program checks an invented project with a scripted model. `tools/site/site.py build <folder>` puts the website together, which GitHub does with each push that changes it (`.github/workflows/website.yml`).

## Looking for unknown flaws

`--hunt` changes three things in a review: the plan says for each file what must hold there (`plan.txt`), each file gets two questions (`follow.txt`, `gaps.txt`), and the judge checks eight findings instead of three. `history.rs` collects what the project has fixed before. In our samples of flaws from November and December 2026, 58 of 248 advisories (23%) name an earlier flaw or fix.

`advisories.rs` asks GitHub for the published flaws of a project. No other part needs it. It gives a hint to a hunt and something to compare a finding with; it never decides that a finding is new.

## Large projects

A review shows the model some code of the 60 files that the ranking finds most likely, and only names of the rest. With `--large` it asks that question in rounds of 60 files, about two for each one that is reviewed. Then every finding goes to the judge, whose answers also give the order: hundreds of findings do not fit into one comparison. The questions are the same as in any other review.

`saved.rs` keeps each answer in the output folder, under the SHA-256 of the whole request, until the report is written. A run that was interrupted asks the same questions and gets these answers without the service.

## Exact results

`waysafe-core::util` fixes how text is measured and sorted and how numbers and times are printed, because finding IDs, saved reports and scores depend on it. `tests/expected` holds the expected results. **Never change them only to make a test pass.**
