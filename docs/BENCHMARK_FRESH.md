# New vulnerabilities: a test that the models cannot know

Models learn published vulnerabilities by heart, so old ones flatter every result. This test uses only flaws that became public after the models' training data ends (Sonnet 5.6: October 2026, Haiku 5.5: June 2026).

## The sample

23 December 2026. `tools/fresh/collect.py 2026-11-01` read all 909 advisories that GitHub had reviewed since 1 November for Go, npm, pip, Maven and Rust. 165 meet the rules in that file: the fix is named clearly, was written and committed on or after 1 November, and changes 1 to 10 code files. `tools/fresh/build.py` left out repositories over 60 MB. From the remaining 145 the runner took one per repository at random (seed 1111): **45 repositories**, 23 npm, 14 pip, 4 Go, 2 Maven, 2 Rust. Fixes are from 1 November to 11 December. Nobody looked at a flaw to choose it.

As in VLoc Bench, each repository is reviewed before and after its fix, without test files, and the model is told only the kind of weakness.

## What the models remember

`tools/fresh/memory.py` asked each model, without any code, which flaws of the project it remembers, and compared the answer with the advisory.

| Remembers this very flaw | Sonnet 5.6 | Haiku 5.5 |
|---|---:|---:|
| **These 45** | **0** | **0** |
| Something similar in the same component | 6 | 1 |
| As a control: the 17 older ones of `BENCHMARK_VLOC.md` | 14 of 17 | 3 of 17 |

## Rules, written before the runs

- The program is the frozen one of the final VLoc test: 10 files, one question to compare the findings, the judge checks the first 3.
- Two runs, each once: Sonnet 5.6 as reviewer and judge, and Haiku 5.5 as reviewer and judge. Opus is not used. Effort medium.
- The main result is, after the judge, whether the main file of a finding is one that the fix changed (all 45), and whether nothing is reported on the fixed version (all 45). Unfinished counts as wrong. File F1 as in VLoc Bench.
- In 19 of the 45 the fixed version still holds another flaw of this list, which was fixed later. Silence is therefore also given for the other 26.
- To compare with older flaws, the findings of the 17 are judged again by the same judges.

## Results, 23 December 2026

All 180 tasks finished; the run was paused once for the usage limit and went on with the same program and settings. In brackets the 95% interval.

After the judge:

| | Sonnet 5.6, 45 new | Haiku 5.5, 45 new | Sonnet, 17 old | Haiku, 17 old |
|---|---:|---:|---:|---:|
| Right file | **25 (56%, 40–70)** | 14 (31%, 18–47) | 15 (88%) | 5 (29%) |
| Published flaw itself reported | **17 (38%)** | 5 (11%) | 11 (65%) | 3 (18%) |
| Nothing reported on the fixed version | 16 (36%) | 25 (56%) | 5 (29%) | 7 (41%) |
| Both (right file and quiet) | 7 (16%) | 6 (13%) | 5 (29%) | 1 (6%) |
| File F1 | 0.384 | 0.233 | 0.595 | 0.239 |
| Before the judge: right file | 28 (62%) | 22 (49%) | 15 (88%) | 14 (82%) |

- Naming the largest code file would be right in 14 of the 45 (31%) and in 8 of the 17 old ones. Haiku with its own judge is no better than that; its judge drops 8 of the 22 right files.
- In the 26 projects whose fixed version has no other flaw of this list, silence is as rare: Sonnet 10 (38%), Haiku 13 (50%).
- Sonnet's right file on new against old flaws: p = 0.02 (Fisher). The samples also differ in other ways (the new projects are not the old ones), so not all of the difference has to be memory.
- Sonnet remembered something similar in 6 projects and was right in 5 of them; in the other 39 it was right in 20 (51%).

"Published flaw itself" was added after the run (`tools/fresh/same.py`). Sonnet compared each finding in a right file with the advisory; nine of the verdicts were read and agreed with. Corrected later the same day from 19 to 17 for Sonnet: in two projects the judge had confirmed another finding in the same file, not this one.

### Where flaws are lost

| | Sonnet 5.6 | Haiku 5.5 |
|---|---:|---:|
| Published flaw reported | 17 | 5 |
| Found, then dropped by the judge or the order | 4 | 4 |
| A changed file was reviewed, the flaw was not seen | 11 | 23 |
| No changed file among the 10 that were reviewed | 13 | 13 |

The 13 are in projects with 65 to 1,641 code files. In projects with up to 20 files Sonnet names the right file in 11 of 14, with more than 400 in 3 of 12.

### What follows

1. The numbers of `BENCHMARK_VLOC.md` are too good, because the model remembers most of those flaws. Use the ones here.
2. Large projects need a better choice of files, or more of them.
3. Too much is reported on fixed versions (64% with Sonnet). Some of it may be real and not yet known: **findings in current versions of other people's projects stay out of public documents and go to their maintainers first.**
4. A small model can review, but it cannot be its own judge.

These 45 have now been looked at. The next test of a changed program needs flaws published after 22 December 2026, collected with the same scripts.

## Improvement of 23 December 2026: which files are reviewed

Two changes, made with the 145 flaws of the 45 projects above, which are used up as a test by this:

1. **The model chooses the files.** The program still puts all files in order. Then one question shows the first 60 with some of their lines, and the names of the others, and the model chooses which to review.
2. **The main findings come first in the report**: at most three, confirmed by the judge, in the order of the comparison. All others follow in short form. Until now the report was sorted by the certainty that each finding got on its own.

Development, 50 versions of 28 projects with more than 30 code files, a changed file among the reviewed ones:

| | Sonnet 5.6 | Haiku 5.5 |
|---|---:|---:|
| First 10 of the ranking (until now) | 26 (52%) | 26 (52%) |
| First 15 of the ranking | 29 (58%) | 29 (58%) |
| 10 chosen by the model | 36–37 (72–74%) | 31–32 (62–64%) |
| **15 chosen by the model** | **41 (82%)** | 33 (66%) |

### What the "false alarms" are

Nine confirmed findings on fixed versions were drawn at random and compared with the code by hand. In seven the code does what the finding says (for one, the running time was measured: twice the input, four times the time), two were left open. They are mostly small weaknesses that nobody has published, not inventions. "Nothing reported on the fixed version" therefore does not measure mistakes, and the program was not made quieter. The comparison is the better filter: of the 21 published flaws that Sonnet found, it had 14 in first place and 20 among the first three, out of 5.3 findings for each project.

### Rules for the check, written before it

- 81 flaws in 26 projects that were not used before (`collect.py` with `--ecosystems composer,rubygems,nuget` and with `--several`, and the projects that were too large for the first sample; up to 200 MB). Nobody has looked at them. Medium effort, no Opus.
- **File choice alone**, one question for each version with more than 15 code files: is a changed file among the 15 chosen ones, against the first 10 and the first 15 of the ranking? Sonnet and Haiku.
- **Whole review**, Sonnet as reviewer and judge, vulnerable version only, one flaw per project (random, seed 1111): 10 reviewed files against 15. Counted after the judge: right file, and published flaw described (`same.py`). Unfinished counts as wrong.
- Each run once. What comes out is written here.
- Added while the two runs were going on, after a trial on 14 large development projects (right file found in 10, left after the judge in 5; the right finding was often in fourth place or later): in a third variant the judge checks the first **six** findings and leads with the first three that it confirmed. It judges the findings of the run with 15 files again (`--judge-again`), without a new review.

### Results of the check

Without any code, Sonnet remembers none of the 26 flaws (something similar in 9 projects).

**File choice**, 76 versions of 24 projects with more than 15 code files, a changed file among the reviewed ones:

| | Sonnet 5.6 | Haiku 5.5 |
|---|---:|---:|
| First 10 of the ranking (until now) | 48 (63%) | 48 (63%) |
| First 15 of the ranking | 53 (70%) | 53 (70%) |
| **15 chosen by the model** | **64 (84%)** | **60 (79%)** |
| Won and lost against the first 10 | 16 / 0 | 14 / 2 |

Each project counted once: 68%, 74%, 80%, 80%.

**Whole review** with Sonnet, 26 projects, vulnerable version, after the judge:

| | Until now, 10 files | **New, 15 files** | New, six checks instead of three |
|---|---:|---:|---:|
| Right file | 7 (27%) | **15 (58%)** | 13 (50%) |
| Published flaw reported | 4 (15%) | **8 (31%)** | 8 (31%) |
| File F1 | 0.168 | **0.314** | 0.266 |
| Right file before the judge | 11 | 19 | 19 |
| Published flaw found at all | 6 | 12 | 12 |
| Files reported for each project | 0.9 | 1.5 | 1.5 |
| Tokens for each project | 217,000 | 242,000 | |

- Right file, new against old: 8 won, none lost (p = 0.008, sign test). Published flaw: 4 won, none lost (p = 0.13), so that is likely but not certain.
- The largest file is right in 6 of 26. These projects are harder than the first 45; do not compare the two tables.
- Six checks bring nothing more and cost more: back to three. In the final program the only difference from the tested one is that number, and that the three main findings are counted among the confirmed ones, which is the same with three checks.
- The model finds the published flaw in 12 of 26 and leads with it in 8. Four are lost in the comparison and at the judge. In 5 projects no changed file was reviewed, and in 9 one was reviewed and the flaw was not seen.
- Haiku was tested only for the file choice. It still cannot be its own judge.

These 26 projects are used up now too.

## The two questions of a hunt, and a judge for what they report

24 December 2026. No fair test of WaySafe as a whole: it used 20 flaws from the two samples above that reviews with Sonnet had missed although they had seen the file. DeepSeek V4.1 Flash with low reasoning got only these files, and was told the kind of weakness. A script asked, not WaySafe.

| | Published flaws found | Reports |
|---|---:|---:|
| The question of a review, asked twice | 2 of 20 | 43 |
| The two questions of a hunt | 3 of 20 | 58 |

- Both took the same number of tokens. The difference can be chance.
- All three were found by the question about gaps in the existing protection. The question that follows a value from outside found one of them again.

Then WaySafe let Sonnet 5.6 judge all 101 reports (`--answers`), which are 79 without repetitions. It was not told the kind of weakness.

| | Judged | Confirmed | Rejected |
|---|---:|---:|---:|
| Match the published flaw | 5 | 0 | 5 |
| Match no published flaw of the test | 74 | 17 | 57 |

- **The judge rejected all five that are known to be right**, so "rejected" is no proof of a false report. These are flaws that the same model had missed as a reviewer.
- "Confirmed" is the opinion of a model. Nobody has checked yet whether the 17 are real, already published elsewhere, or still in the code of today.
- No question was declined. About 1.5 million tokens.

## A second judge

26 December 2026. Development: the 26 projects are those of the check above, which are used up as a test. Of the 12 flaws that Sonnet had found in them, 8 were reported; four were lost because the judge rejected them or never saw them. DeepSeek V4.1 Flash with low reasoning was asked about the 116 findings that the first judge (Sonnet 5.6) had not confirmed, once and with the same question.

Written down before: it is worth having if at least 2 of the 4 come back, and no more than half of the 116 are confirmed.

| | First judge alone | With the second judge |
|---|---:|---:|
| Published flaw confirmed | 8 of 26 | 10 of 26 |
| Published flaw among the three main findings | 8 of 26 | 9 of 26 |
| Confirmed findings | 44 | 119 |

- **2 of the 4 came back, but 75 of the 116 were confirmed (65%). So it did not pass**, and it is not used unless somebody asks for it.
- The other 72 confirmed findings are not all wrong. Nobody has checked them.
- Being stricter does not help. Counting only what the second judge is at least 75% sure of leaves 44 more findings and one of the four flaws; from 80%, 30 more findings and none.
- In a test with 20 known flaws and their fixed versions, the same model had confirmed 17 of the flaws and 3 of the fixed versions. A whole review also reports many small things that nobody has published, and to these it says yes as well.
- 2.1 million tokens, about $1.
