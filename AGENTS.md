# Instructions for agents working on WaySafe

Read [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [STATUS.md](STATUS.md) first.

## Goals

1. High quality results.
2. The program does the heavy lifting, so that a small model is enough.
3. Instructions to models state clearly what is authorized and that the purpose is defence.

## Rules

- Never put secrets, personal data, transcripts, private source code or findings about current versions of other people's projects in git.
- Never change an expected result only to make a test pass.
- Raise `PROMPT_VERSION` with every change of a text that a model reads, and `RULES_VERSION` with every change of what a score means.
- A benchmark's rules are written down before it runs. Projects that were used to improve the program are no test any more.
- Runs with a model cost money and send source code to a service. Ask before you start one.

## Checks before a commit

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Say what passed, what failed and what was not run.
