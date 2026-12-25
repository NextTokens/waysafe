# RealVuln

[RealVuln](https://realvuln.com/dashboard.html) ranks whole tools, also ones with AI, by what they find in 208 deliberately vulnerable projects (Python, Java, TypeScript, JavaScript). Ranking by F3, in which a missed flaw weighs nine times a false report. It is made by Kolega, whose own product is first. The answers for 203 of the projects are public.

**State on 25 December 2026: the Python run is done and handed in as [pull request 73](https://github.com/kolega-ai/Real-Vuln-Benchmark/pull/73). It is not yet accepted.**

## Result: all 66 Python projects

One run on 25 December 2026 with version 0.3.0 and Claude Haiku 5.5 at medium reasoning, over the Claude API. The rules were written down before. No project failed, and none was repeated.

| | |
|---|---|
| F3 | **64.8** (64.1 without the four projects that WaySafe was improved with) |
| Flaws found | 1,299 of 1,899 (68%) |
| Reports that are right | 1,299 of 2,967 (44%) |
| Place in the Python ranking of 27 November 2026 | 9 of 35, with F3 34.6: the five projects with secret answers count as missed |
| Questions | 813, none declined |
| Tokens | 13.4 million read, 2.7 million written |
| Cost and time | $2.68, 17 minutes |

On the same projects the published entry of Claude Opus 5 found 1,301 flaws, with 799 wrong reports instead of 1,668, for $90.68.

## How to run it

```bash
git clone https://github.com/kolega-ai/Real-Vuln-Benchmark    # here d376b96, benchmark version 4.0.0
```

On the [control page](CONTROL_PAGE.md): add this folder under *Models and tests*, then *Run a test*. Or without the page:

```bash
target/release/waysafe-bench realvuln --realvuln-dir Real-Vuln-Benchmark --languages python --trial \
  --provider anthropic --model claude-haiku-5-5 --reasoning medium --prices 0.1,0.5 -o results/trial
```

- It asks the same questions as `waysafe research --audit`. No answers of the benchmark are read before everything is reviewed.
- `--trial` takes only the projects that WaySafe was improved with. Leave it out for the real run.
- The projects are fetched at the commits that the benchmark names, into its folder `repos/`. A folder with other code is refused.
- If the service is busy, WaySafe waits as long as it is told to, up to ten minutes for a question. A project that failed is tried once more at the end. The same command (or *Go on*) continues a run that was stopped, and only with the very same program and settings.
- `usage.json` counts every answer that was paid for, also of projects that failed. What the service charges can still differ a little.
- At the end RealVuln's own program scores the results, which needs Python 3, and puts them into its published ranking as its website does. That gave the same ranking as realvuln.com on 24 December 2026, for all entries and languages. A project without a result counts as missed.
- `scan-results/<project>/<name of the entry>/` holds what can be handed in: `results.json` in the form of Semgrep, and `run-1.metrics.json` with tokens, time and cost. No other JSON file may lie there: the benchmark would count it as a second run without a finding and halve the score.

`tools/realvuln/compare.py` compares published entries on the same projects.

## First results: 12 projects for development

Drawn at random (seed 20261223): 4 Python, 4 Java, 3 TypeScript, 1 JavaScript; 48,000 lines. All entries on the same 12, their published files, the same scorer:

| | F3 | Found | Correct reports |
|---|---:|---:|---:|
| Kolega DevSec Max | 77.5 | 88% | 38% |
| Daybreak Blue (Codex) | 70.3 | 72% | 60% |
| AccuKnox TraceHunt | 64.7 | 74% | 31% |
| **WaySafe a2, Sonnet 5.6** | **54.7** | 63% | 25% |
| WaySafe a1, Haiku 5.5 | 52.0 | 72% | 15% |
| WaySafe a2, Haiku 5.5 | 51.4 | 60% | 23% |
| WaySafe a1, Sonnet 5.6 | 50.2 | 76% | 12% |
| DeepSeek V4.1 Flash | 50.1 | 50% | 53% |
| Sonnet 5 in Claude Code | 40.1 | 39% | 55% |

a1: every file, two questions. a2: one more question at the end that leaves one report for each cause (`consolidate.txt`). One run each. Differences of a few points can be chance, and the order on all 208 projects can be another one.

These 12 are for development and must not be quoted as WaySafe's result. A changed program is measured on other projects.

A gentler last question was tried on the saved lists of a1 with Sonnet: name only the reports to take out, sorted by kind of weakness (F3 52.8) or by file (53.6; at best 56.5 with a limit on the certainty that was chosen afterwards). That is not clearly better than 54.7, so nothing was changed.

## What a submission needs

1. **One language is enough** for a place in the ranking of that language (checked on 24 December 2026): "Runs limited to one or two languages appear on their language tabs." An entry needs at least 69% of the projects of the language; the others count as missed. The overall ranking needs all three languages.

| Language | Public projects | Lines | Tokens at the rate of the 12 | Entries now |
|---|---:|---:|---:|---:|
| Python | 66 | 133,782 | 16 million (measured) | 34 |
| TypeScript and JavaScript | 74 | 607,252 | about 49 million | 11 |
| Java | 63 | 1,723,295 | about 224 million | 5 |

   The Python ranking also counts the five large projects with secret answers. Without them they are missed, as for most entries there, so its scores look low.
2. The folder `scan-results` of the run in a pull request.
3. Optional, about 270 million tokens more: the five large projects with secret answers. Findings go to `https://results.realvuln.com/score`, 10 tries a day. Without them their 1,944 flaws count as missed.

A submission makes the findings, the name and the model public for good.
