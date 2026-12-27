# The control page

```bash
waysafe ui
```

On Windows, double-click *Start WaySafe* in the folder of the [download](../README.md#install).

A page opens in your browser. If it does not, copy the link from the terminal (on Windows the black window). The link holds a key, so do not pass it on. To close WaySafe, press Ctrl-C in the terminal, or close the black window.

## What you can do

- **Check a project.** Choose a folder and how thorough to be. The quick scan needs no AI and costs nothing. With AI, parts of the source code are sent to the model service that you choose.
- **Check a large project.** *Large project* under *How thorough* reviews as many files as you say, chosen in rounds, and every finding is judged. Before you start you see about how many tokens it takes, what that costs if you have entered prices, and how long. A limit of tokens holds for the reviewer and the judge together, and the most severe findings are judged first. *Go on* continues after it.
- **Look for flaws that nobody has reported.** A choice under *Check a project*. For each file the AI gets two questions instead of one: where can input from outside go wrong, and which place did the existing protection forget? What the project has fixed before is a hint, from its change log and, if you want, from GitHub. This takes about twice the tokens. It is new and has not been measured yet.
- **Follow up findings.** The main findings of a check with AI go into the *Findings log* by themselves; from other results you add them. There you say what you think of each (real, reported, fixed, known, not a flaw), keep notes, and get a draft of a report for the makers of the project. WaySafe sends nothing by itself.
- **Report only what is checked.** Each finding has a list *Before you report it*. Three different AI models have to agree on it, and none may disagree. In a test with 20 known flaws, three models agreed on 14 of them, but also on 2 of the 20 versions in which the flaw was fixed. *Let WaySafe check* does the next steps: it gets the newest version from GitHub and looks for the quoted code in it, asks for the published flaws and stops if one looks similar, and reads the rules of the project. It also stops if these say anything about AI or scanners, because some projects do not want such reports. GitHub learns only the name of the project. A person can stand in for each step. The last one is always yours: the report goes out under your name. Until then the draft is headed *NOT READY TO SEND*, and the finding cannot be marked as reported. The report says openly if only AI has checked it. The checks of the version and of what is public hold for 7 days, and any change after the approval needs a new one. This is a help against mistakes: whoever can change the files of WaySafe can also change this.
- **Ask a second judge.** A judge also rejects real flaws. A second one, from another maker, can look at everything that the first has not confirmed: choose it under *Check a project*, or press *Ask a second judge* on a result. What it confirms is added to the result and to the findings log, marked with the opinions of both. It takes nothing away. It also lets more through: in our test it brought back 2 of 4 lost flaws, and said yes to 72 other findings that nobody has checked.
- **Get a second opinion.** *Ask another AI* in the findings log lets a model of your choice judge the findings shown there, or a single one. It does not learn what the first judge said. The log shows how many of the judges agree. If the code of a finding has changed since, it says so and asks nobody.
- **See what is public already.** For each finding in the log, and needed before a report if the project is on GitHub: GitHub is asked for the published flaws of the project, and similar ones are shown. Only the name of the project is sent. That nothing is similar does not prove that a finding is new.
- **Run a test.** WaySafe reviews projects whose flaws are known and counts how many it finds. Before you start you see about how many tokens it takes, what that costs if you have entered prices, and how long. You can set a limit of tokens.
- **Stop and go on.** A stopped test keeps what it has finished and goes on from there, also after WaySafe was closed. So does a check of a large project. Any other check begins again.
- **Results.** Click on a project to see what was found, where, and what the judge says. Choose two or more tests to compare them: the page says whether a difference is clear or could be chance.
- **Save to share.** One HTML file with the whole result, which opens in any browser and can be printed as PDF. It holds no folders of your computer. Findings may be real flaws that nobody has published yet, so share it with care.

## Models and tests

Under *Models and tests* you add model services with their address and key, and the folders of tests.

- Keys stay on this computer, in `keys.env`, which only you can read. They are never shown again. A key can also come from the environment or from a file named under `keyFiles` in the settings. Those come first, and a key that is there has to be changed there.
- A Claude key is for one workspace or for the whole organization (*Scope* in the Claude Console). One for the whole organization also needs the ID of a workspace, from platform.claude.com/settings/workspaces. Enter it with the service, or put it where the keys are, as `ANTHROPIC_WORKSPACE_ID`.
- Mark a service as **only for work by hand** if its terms forbid scripts, as some subscriptions do. It is then not offered for tests.
- **Reasoning** says how much the models of a service think before they answer. Many services take the highest level if you say nothing. *Low* is the cheapest and fastest.
- An address without encryption is only accepted on this computer.
- Tests can be [VLoc Bench](https://github.com/cisco-foundation-ai/vulnerability-localization-benchmark), [OWASP BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython), [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), or your own in the form of VLoc Bench (`data/manifest.csv`).
- A test with RealVuln gives a score and the place that WaySafe would have in its public ranking ([more](BENCHMARK_REALVULN.md)). It begins with a trial on a few projects. Nothing is handed in.

## From another device

`waysafe ui --lan` also lets other devices in your own network open the page. It prints the links for them, with the address of this computer in your network and in a VPN such as Tailscale. `"lan": true` in `settings.json` does the same at every start.

- **Whoever has the link can use WaySafe**, with your keys and the folders of this computer. Pass it on to nobody.
- The connection is not encrypted. Use it only in a network that you trust, or over a VPN.
- Addresses outside of private networks are refused. Do not forward the port in your router.

## Where things are

Everything is in `~/.local/share/waysafe`, on Windows in `%LOCALAPPDATA%\waysafe` (another place: `--data`). `settings.json` holds the settings, `log.json` the findings log, `runs/` the results, `removed/` what you have removed from the list, and `programs/` the versions that tests were started with.

A test in `settings.json` can name the model that it is meant for, which is then chosen by itself: `"reviewer": { "connection": "claude-api", "model": "claude-haiku-5-5" }`.

`settings.json` can also name a program that a service on this computer needs. It is started with the first request and ended with WaySafe:

```json
"helper": { "command": ["/usr/bin/my-model-server", "--port", "8000"], "folder": "/home/me" }
```
