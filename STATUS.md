# Status

December 2026, version 0.5.0.

**Works:** the control page (`waysafe ui`), scan without a model, map, research with a model (long conversation, file by file with `--review`, whole project with `--audit`), judge, cases and reproduction in Docker, reports as JSON, Markdown and SARIF, the hosted service, and the benchmarks.

**Outside check in the CLI.** WaySafe can compare a file produced in two isolated runs with a control that changes only the cited line. The result is an observation for a person to review. A script can create the output without running the flagged code. [How to compare files](README.md#comparing-a-file-effect).

**Results on flaws that no model can know** ([docs/BENCHMARK_FRESH.md](docs/BENCHMARK_FRESH.md)): in 26 larger projects WaySafe with Sonnet 5.6 names the right file in 15 (58%) and reports the published flaw in 8 (31%).

**Result on RealVuln, Python** ([docs/BENCHMARK_REALVULN.md](docs/BENCHMARK_REALVULN.md)): version 0.3.0 with Haiku 5.5 found 1,299 of 1,899 flaws in 66 projects for $2.68 (F3 64.8). That would be place 9 of 35. Handed in on 25 December 2026 ([pull request 73](https://github.com/kolega-ai/Real-Vuln-Benchmark/pull/73)), not yet accepted.

**Not measured yet:** `--large`, for projects with thousands of files. It was tried out with a stand-in for the model on a project with 10,531 files, and used once with real ones (Haiku 5.5, judge Sonnet 5.6). That shows that it works, not how much it finds. Also `--hunt` as a whole, which looks for unknown flaws. Its two questions alone found 3 of 20 flaws that WaySafe had missed, the question of a normal review 2 ([details](docs/BENCHMARK_FRESH.md#the-two-questions-of-a-hunt-and-a-judge-for-what-they-report)). All tests of reviews so far told the model the kind of weakness (`waysafe-bench vloc --no-hint` does not).

**Not possible yet:** calling a finding validated or proven. Until version 0.4.2 the word of a reproducer was enough, and in the control page a click. Now that makes a case `unproven`, and a person has to verify it, until WaySafe can check an effect itself. A finding can only be marked as reported after five steps, with the word of a person and the approval of the owner ([details](docs/CONTROL_PAGE.md)).

## Next

1. Establish whether the specific flaw caused the observed effect before calling it proven.
2. Measure `--hunt`, with and without the kind of weakness.
3. Flaws in reviewed files that are not seen (9 of the 26).
4. The comparison and the judge lose 4 of 12 found flaws.
5. A small model cannot be its own judge.
6. The list for whole projects is too long: 44% of it counts as correct in RealVuln (Python).

A new test needs flaws published after 22 December 2026.

## Not tested

- macOS, and the Railway file.
- On Windows: reproduction in Docker and the benchmarks. Scans, research and the control page are tested there.
