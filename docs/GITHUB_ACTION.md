# WaySafe in GitHub Actions

An AI model reads the files that a pull request changes, or the whole project. The findings are shown under *Security*, and in the pull request next to the changed lines.

## Set it up

1. In your repository, open *Settings*, *Secrets and variables*, *Actions*, and add your key as `ANTHROPIC_API_KEY`.
2. Add this file as `.github/workflows/waysafe.yml`:

   ```yaml
   name: WaySafe
   on:
     pull_request:
     workflow_dispatch:
     schedule:
       - cron: "17 5 * * 1" # each Monday
   permissions:
     contents: read
     security-events: write # to show the findings under Security
     actions: read # only needed in a private repository
   concurrency:
     group: waysafe-${{ github.ref }}
     cancel-in-progress: true
   jobs:
     waysafe:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v7
         - uses: NextTokens/waysafe@v0.8.0
           with:
             api-key: ${{ secrets.ANTHROPIC_API_KEY }}
             # Fewer false alarms: a better model checks the findings, for 3 to 7 cents each.
             # judge-model: claude-sonnet-5-6
   ```

3. Under *Actions*, *WaySafe*, press *Run workflow*. The first run reads the whole project, so GitHub knows what was there before a pull request.

## What the model reads

- For a pull request, or one in a merge queue: the files that it changes. They are read whole, together with the functions that they call.
- Otherwise the whole project, at most 300 files (`max-files`), the most likely ones first.
- Never tests, large data files, or what others have made, such as `node_modules`.

## Where the findings are

- **Public repository:** under *Security*, *Code scanning*, where only people see them who can write to the repository. The log and the summary of a run can be read by everybody, so they only say how many there are. A finding in a line that a pull request changes is also shown there, to everybody.
- **Private repository:** in the summary of the run. With GitHub Code Security also under *Security*, if you set `code-scanning: true`.

If you dismiss a false alarm under *Security*, it stays dismissed, also if the line moves. It can come back when that code changes, or when the AI calls it another kind of weakness.

A finding is a lead, not a proof. WaySafe checks that the quoted lines are in your code, not that the weakness is real. In [our test with 66 Python projects](BENCHMARK_REALVULN.md), Haiku 5.5 found 68% of the known flaws, and 44% of its reports were right. An AI also does not find the same things each time, so an alert can disappear without a fix.

A better model as a judge (`judge-model`) takes out most of the wrong reports, and some of the right ones. It also rejects flaws that are there on purpose, so leave it out when you try WaySafe on a practice app.

## What it costs

You pay the AI service for the tokens. GitHub's machines are free for public repositories.

| | |
|---|---|
| Reading with Haiku 5.5 | about 20 cents for a megabyte of code: 14 MB in 3,567 files cost $2.68 |
| A usual pull request | about a cent |
| A judge such as Sonnet 5.6 | 3 to 7 cents for each finding that it checks, 10 at most (`max-judged`) |

Sonnet 5.6 costs 20 times as much as Haiku 5.5 for the same tokens. Set `max-files` before you let a larger model read a large project.

## Settings

| Input | Usual value | |
|---|---|---|
| `api-key` | | The key for the AI service. Without it only the scan without AI runs |
| `provider` | `anthropic` | `openai`, `gemini`, or `openai-compatible` and `anthropic-compatible` for others |
| `model` | `claude-haiku-5-5` | Reads the code. You have to name one for each other provider |
| `judge-model` | none | A better model of the same service that tries to refute the findings. Only what it confirms is shown |
| `max-judged` | `10` | How many findings the judge checks, the most important ones first |
| `reasoning` | the service decides | How much the models think: `low`, `medium` or `high` |
| `base-url` | | The address of the service, if it is not the usual one |
| `path` | `.` | The folder to check |
| `max-files` | `300` | How many files the model reads at most |
| `fail-on` | `never` | Fails if a finding is at least this severe: `low`, `medium`, `high`, `critical` |
| `code-scanning` | `auto` | `true` or `false`. `auto` means only for public repositories, where it is free |
| `program` | | A `waysafe` that is on the machine already, to use instead of the download |

The outputs are `findings` (a number), `report` and `sarif` (files on the machine, which GitHub deletes after the job). If you keep the report as an artifact of a public repository, everybody can download it.

If your Anthropic key is for a whole organization, also name the workspace, as `ANTHROPIC_WORKSPACE_ID` under `env`.

**Is a judge worth it?** In a test with 20 known flaws and the fixed versions of the same code, Sonnet 5.6 confirmed 16 of the flaws and 3 of the fixed versions. So most false alarms go away, and some real findings too. A small model cannot judge itself.

**Another service**, for example one that works like OpenAI's:

```yaml
        with:
          provider: openai-compatible
          base-url: https://openrouter.ai/api/v1
          model: the-name-of-the-model
          api-key: ${{ secrets.OPENROUTER_API_KEY }}
```

## What leaves your repository

The code that is read goes to the AI service that you choose, and to nobody else. The log names its address before anything is sent. The key goes only there too.

**Pull requests from forks** get no secrets from GitHub, so there only the scan without AI runs. WaySafe refuses to run on `pull_request_target`, because strangers could spend your money with it.

**The program** comes from [the release](https://github.com/NextTokens/waysafe/releases) with the same version as the action. GitHub built it from the public source code. Before the action starts it, it compares the checksum and, on GitHub's own machines, the signature that says so. You can name the action by the full number of its commit instead of `v0.8.0`: `NextTokens/waysafe@<commit>`.

## If something is wrong

[Open an issue](https://github.com/NextTokens/waysafe/issues) for an error, a wrong finding or a strange answer of the AI. Everybody can read issues, so leave out secrets and private code. A flaw in WaySafe itself belongs in a [private report](https://github.com/NextTokens/waysafe/security/advisories/new).

## Without AI

Without a key, WaySafe looks for some patterns in JavaScript, TypeScript and Python. That is free and sends nothing, but in the same test it found only 6% of the known flaws.
