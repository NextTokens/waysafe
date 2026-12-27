# Deception Benchmark

[Deception Benchmark](https://github.com/aws-security-labs/deception-bench) by Amazon (July 2026) has 14,822 single files in 16 languages. One half is vulnerable. The other half has the same risky operations, and a detail that stops the misuse. 6,628 files come with a described environment, which can change the answer. For each one a tool says "vulnerable" or "safe", with a reason.

The answers are secret: results are sent to Amazon, which counts them and publishes them with permission. Agent systems that take several steps and use tools are counted apart from single models. Of the 24 published results, all of single models, the best is 79.3% right (Claude Opus 5). None is below 10% in both false alarms and misses.

**State on 27 December 2026: WaySafe can answer it. No model has been asked about Amazon's files yet, and nothing was handed in.** Before that, WaySafe practices on other files, whose answers are public, to choose the models. What it reaches there is no score, because those files are easier.

## How WaySafe answers

1. One model looks at the file: the place with the strongest case, the way of the input to it, each protection on that way, and the environment.
2. Another model gets the file and this answer, and checks it. If the first one says "vulnerable", it looks for what stops the misuse; if "safe", for what gets past the protection.
3. Both say how likely it is that the code is vulnerable. The mean decides.

WaySafe checks that the line on which a model bases its answer is really in the file. If not, it asks once more. The questions: `crates/waysafe-bench/assets/deception.txt` and `deception-check.txt`.

Most of the files are one of a pair that differs in a detail. Comparing the two would give the answer away, so **every file is judged on its own**, and WaySafe never compares samples.

## How to run it

```bash
git clone https://github.com/aws-security-labs/deception-bench
target/release/waysafe-bench deception --deception-dir deception-bench -o results/trial --count 100 \
  --provider anthropic --model claude-haiku-5-5 --reasoning medium --prices 0.1,0.5 \
  --judge-provider openai-compatible --judge-base-url <address> --judge-model <another model> --judge-prices 0.3,1.2
```

- `--no-judge` instead of the last line leaves out step 2 and asks one model once. In our practice that was cheaper, and right more often.
- `--max-cost 5` ends the run when it has cost $5. A higher limit goes on from there.
- Leave out `--count` for all samples. The same command goes on after a stop, and asks nothing twice.
- `predictions.jsonl` is what can be handed in, `summary.json` has the tokens and the cost.
- For samples of the same form whose answers are known, `--labels <file>` counts how many are right. Each line is `{"id": "...", "label": "vulnerable"}` or `"safe"`.

The data are under CC BY-NC 4.0 and are not part of this repository.
