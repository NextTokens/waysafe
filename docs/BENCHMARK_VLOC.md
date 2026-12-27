# Cisco VLoc Bench

[VLoc Bench](https://cisco-foundation-ai.github.io/vulnerability-localization-benchmark/) asks for the files of a real project in which a published flaw sits. Each project is reviewed before and after its fix. The model is told only the kind of weakness. Test files are hidden. An unfinished task counts as wrong. Its public list is for models, not for tools.

**Models know most of these flaws by heart, so these numbers are too good.** [BENCHMARK_FRESH.md](BENCHMARK_FRESH.md) is the honest test.

## File by file, final test

23 December 2026, 17 projects that WaySafe had never run on, one run with a frozen program and rules written before. WaySafe picks ten files and asks about each in a new conversation without tools. One question puts the findings in order, and the judge checks the first three. Judge: Opus 5.6.

| Of 17, after the judge | Sonnet 5.6 | Haiku 5.5 |
|---|---:|---:|
| Names a file that the fix changed | **14** | 11 |
| File F1, main files | 0.589 | 0.463 |
| Reports nothing on the fixed version | 7 | 9 |
| Both right | 6 | 5 |
| Right file before the judge | 15 | 14 |

- Always naming the largest file is right in 8 of the 17.
- Read next to the advisories, 12 of the 14 hits describe exactly the published flaw, one has the same cause with other examples, and one is another way past the same check.
- 148,000 tokens for each task. No model declined a question.
- **Asked directly, without any code, Sonnet describes 14 of these 17 flaws from memory, Haiku 3.** So the 14 hits do not show what Sonnet finds by itself.

## One long conversation with tools

22 and 23 December 2026, `gemini-4-hydrogen-medium`, judge `gemini-4-neon-medium`: the model lists, searches and reads by itself. This is `waysafe research` without `--review`.

| With judge, main file of each finding | First 20 projects | 20 others |
|---|---:|---:|
| Names a file that the fix changed | 11 | 5 |
| Reports nothing on the fixed version | 11 | 8 |
| Both right | 7 | 1 |
| File F1 | 0.392 | 0.103 |
| Tokens for each task | 563,000 | 599,000 |

The program was improved on the first 20, so only the second column is a fair test. Always naming the largest file is right in 9 and in 7.

**Why it misses.** In 10 of the 15 misses among the others, the model had at least some of the lines that the fix changed on its screen. So the larger problem is to recognise the flaw. The same model, shown one changed file at a time in a new conversation without tools, reported a flaw there in 9 instead of 5 projects, and Sonnet 5.6 in 15. That led to the review file by file:

| The 20 others | Long conversation, `hydrogen-medium` | File by file, Sonnet 5.6, judge Opus 5.6 |
|---|---:|---:|
| Names a file that the fix changed | 5 | **9** |
| Reports nothing on the fixed version | 8 | 8 |
| Both right | 1 | 4 |
| File F1 | 0.103 | 0.260 |
| Tokens for each task | 599,000 | about 170,000 |

Models and method changed together, so this does not say which of the two helped more.

## Judging what a model said elsewhere

`--answers <file>` asks for no review. It takes answers that a model gave outside of a run, and the judge checks every flaw in them, in the vulnerable version of the project. Each line of the file is one JSON object: `{"id": "<alphaId>", "path": "src/a.js", "flaws": [{"title": "…", "line": 12, "cwe": 22, "why": "…", "input": "…"}]}`.

```bash
waysafe-bench vloc --vloc-dir <list> --answers said.jsonl --dry-run
waysafe-bench vloc --vloc-dir <list> --answers said.jsonl --judge-model <model> -o <folder>
```

- `--dry-run` says how many reports there are and about how much the judge would read. It asks no model.
- Reports of the same kind within three lines of each other are judged once. A line that the file does not have is counted as unusable.
- The judge is not told which kind of weakness was published.
- The result has no score, because the projects were chosen for the reports. The control page shows it under *Results*, and from there findings go into the log.
- "Confirmed" is the opinion of a model, not a proof.

## A second judge for a saved run

`--judge-again <folder>` judges the findings of an earlier run with `--review` again, without a new review. With `--unconfirmed` the judge of that run keeps its word, and `--judge-model` names a second one, which is asked only about what the first has not confirmed. `--second-judge-model` does both in one run.

```bash
waysafe-bench vloc <options of the earlier run> --judge-again <its folder> --unconfirmed --judge-model <another model> -o <folder>
```

To repeat a run: `waysafe-bench vloc --help`.
