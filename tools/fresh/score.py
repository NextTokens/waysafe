#!/usr/bin/env python3
"""Scores runs of `waysafe-bench vloc --review` under the rules of docs/BENCHMARK_FRESH.md.

usage: score.py <run folder> [--open <still-open.json>] [--memory <memory.json> <model>] [-v]
"""
import json, sys
from math import comb
folder = sys.argv[1]; arg = lambda name, n=1: sys.argv[sys.argv.index(name) + n] if name in sys.argv else None
R = {(r["alphaId"], r["phase"]): r for r in map(json.loads, filter(str.strip, open(f"{folder}/vloc-results.jsonl")))}
E = {e["alphaId"]: e for e in json.load(open(f"{folder}/sample-manifest.json"))["entries"]}
still = json.load(open(arg("--open"))) if arg("--open") else {}
ok = lambda r: bool(r) and r["outcome"] == "scored"
hit = lambda i, k: ok(R.get((i, "a"))) and bool(set(R[i, "a"]["groundTruthFiles"]) & set(R[i, "a"][k] or []))
quiet = lambda i, k: ok(R.get((i, "b"))) and not R[i, "b"][k]
def f1(i, k):
    if not hit(i, k): return 0
    g, s = set(R[i, "a"]["groundTruthFiles"]), set(R[i, "a"][k]); return 2 * len(g & s) / (len(g) + len(s))
def interval(k, n):
    """95%, exact (Clopper and Pearson), by bisection."""
    tail = lambda p, a, b: sum(comb(n, j) * p**j * (1 - p)**(n - j) for j in range(a, b))
    def solve(f):
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2; lo, hi = (mid, hi) if f(mid) else (lo, mid)
        return lo
    return (0 if k == 0 else solve(lambda p: tail(p, k, n + 1) < .025), 1 if k == n else solve(lambda p: tail(p, 0, k + 1) > .025))
def show(name, ids):
    n = len(ids)
    if not n: return
    line = lambda k: "right file %d (%.0f%%, %.0f to %.0f) | F1 %.3f | quiet %d (%.0f%%) | both %d (%.0f%%)" % ((h := sum(hit(i, k) for i in ids)), 100 * h / n, *(100 * x for x in interval(h, n)),
        sum(f1(i, k) for i in ids) / n, (q := sum(quiet(i, k) for i in ids)), 100 * q / n, (b := sum(hit(i, k) and quiet(i, k) for i in ids)), 100 * b / n)
    print(f"{name}, {n}\n   before the judge: {line('submittedResearcherPrimary')}\n   after the judge:  {line('submittedJudgePrimary')}\n   first finding:    {line('submittedFirst')}")
ids = list(E)
show("All", ids)
if still: show("Fixed version without another listed flaw", [i for i in ids if not still[E[i]["ghsaId"]]])
print("largest file is right in", sum((R.get((i, "a")) or {}).get("largestCodeFile") in E[i]["groundTruthFiles"] for i in ids), "of", len(ids))
print("unfinished", sum(not ok(R.get((i, p))) for i in ids for p in "ab"), "| tokens per task", round(sum(r["researcherTokens"] + r["judgeTokens"] for r in R.values()) / max(1, len(R))),
      "| judge yes/no", [sum(r[k] for r in R.values()) for k in ("judgeConfirmed", "judgeRejected")])
if "-v" in sys.argv:
    for i in sorted(ids, key=lambda i: E[i]["repoFullName"]):
        a = R.get((i, "a")); print(f"  {E[i]['repoFullName'][:40]:40} {E[i]['ecosystem']:6} files {a and a.get('nonTestCodeFileCount')}  before {'yes' if hit(i, 'submittedResearcherPrimary') else '-':4} after {'yes' if hit(i, 'submittedJudgePrimary') else '-':4} quiet {'yes' if quiet(i, 'submittedJudgePrimary') else '-'}")
