# The map: where to look first

`crates/waysafe-runtime/src/ranking` orders the files and functions of a repository by how likely they hold a given kind of weakness. It needs no model, no network and no build, and knows Go, Java, JavaScript, TypeScript, Python, Rust, C, C++, C#, Kotlin, Scala, Swift, PHP and Ruby.

```bash
waysafe map /path/to/source --cwe CWE-22,CWE-89     # without --cwe: every kind of weakness
```

It says where to look. It never says that something is wrong, and nothing on it becomes a finding by itself.

## How it works

1. `code.rs` removes comments and strings and finds the functions, in the same way for every language. It is no parser: a mistake moves a file in the order, nothing more.
2. `classes.rs` holds 20 kinds of weakness. Each has its CWE numbers, the operations it needs (such as opening a file), and words that programmers use around it.
3. `mod.rs` measures 21 numbers per file: size, branches, input from outside, words in names, paths and code, operations, how many other files use it, and whether it is generated or an example. Rare words count more. 9 numbers order the functions in a file.
4. The weights were fitted with `tools/ranking/fit.py`.

## How good it is

23 December 2026, on repositories of Cisco VLoc Bench up to 60 MB, before the fix, without test files. The question: is a file that the fix changed among the first ones? The repositories were divided before anything was measured (`tools/ranking/split.py`). The weights saw only the first group. The second was looked at once, after the code was final. 75 entries from 17 other repositories were left out for live runs.

| Share with a changed file among the first | 5 | 10 | 20 | 40 |
|---|---:|---:|---:|---:|
| **101 entries not used before: map** | **71%** | **82%** | **91%** | **94%** |
| Largest files first | 65% | 74% | 81% | 86% |
| Map, kind of weakness not given | 67% | 74% | 85% | 95% |
| 225 entries used for the weights, cross-checked: map | 57% | 68% | 80% | 87% |
| Largest files first | 45% | 53% | 66% | 78% |

- Against "largest files first", on the 101: exact p = 0.21, 0.08, 0.01 and 0.01 for 5, 10, 20 and 40. So the gain is shown for the first 20 and 40 files, not for the first 5.
- **Without the kind of weakness it is not better than size for the first 10.**
- In a changed file with more than 8 functions, a changed function is among the first three in 68% (longest first: 64%). For the first one: 47% against 31%.
- The slowest repository took 1.9 seconds.
- After the check one error was corrected: Java annotations were taken for functions. The results on the 225 stayed the same. The 101 were not measured again.

What did not help and was left out: the order of files in the same folder, the share of relevant lines, the strongest single function, places instead of shares.

To repeat it: `waysafe-bench rank --help`. The archives come from GitHub and are not in git.
