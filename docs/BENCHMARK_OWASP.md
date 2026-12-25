# OWASP BenchmarkPython

22 and 23 December 2026. Small Python programs of about 60 lines, half of them safe, with names and comments that could give the answer away removed. Models: `gemini-4-hydrogen-medium`, judge `gemini-4-neon-medium`. The main measure was fixed before the runs: right answers after the judge, all cases together. In brackets: exact 95% intervals.

| | Found | False alarms | Score |
|---|---:|---:|---:|
| 111 cases (seeds 1337 and 2027), first version | 47/55 (73.3–93.5%) | 0/56 (0.0–6.4%) | +85.5% |
| The same 111, improved version | 53/55 | 0/56 | +96.4% |
| **55 cases that played no part in the changes** (seed 4242), first version | **37/41** | **0/14** | **+90.2%** |
| **The same 55, improved version** | **41/41** (91.4–100%) | **0/14** (0–23%) | **+100%** |

The changes were made from the misses in the 111 cases, so only the last two rows are a fair test. **The gain also shows there, but there are too few cases to rule out chance** (p = 0.13). No case got worse. Of the four that were gained, two are XXE findings whose check the model's safety filter had blocked (the judge is now asked again without the attack scenario), one is a session flaw (the instructions now name this class), and in one the model had misquoted a line before.

Tokens for each case: 93,000 before, 106,000 after.

These are tiny files, and a plain question to a good model finds all of them too. **This benchmark says little about real projects.** For those see [BENCHMARK_VLOC.md](BENCHMARK_VLOC.md) and [BENCHMARK_FRESH.md](BENCHMARK_FRESH.md).
