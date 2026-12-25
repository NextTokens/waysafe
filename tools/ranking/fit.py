#!/usr/bin/env -S uv run --with numpy python
"""Finds the weights in crates/waysafe-runtime/src/ranking/mod.rs, and says how good the
ranking is on repositories that the weights were not fitted on.

    waysafe-bench rank --vloc-dir <dir> --split split.json --group dev -o dev.jsonl
    fit.py dev.jsonl changed.json            prints both lists of weights

The model is a conditional logit: in each repository the files that the fix changed compete
with all others, and in each of these files the functions that it changed with the others.
"""
import hashlib, json, sys
import numpy as np

L2, STEPS, FOLDS = 0.05, 400, 5

def shares(X): return X / np.maximum(X.max(0), 1e-9)

def fit(cases):
    cases = [c for c in cases if c["y"].any() and not c["y"].all()]
    scale = np.maximum(np.vstack([c["Z"] for c in cases]).std(0), 1e-6)
    Z = [c["Z"] / scale for c in cases]; T = [c["y"] / c["y"].sum() for c in cases]
    w = np.zeros(len(scale)); m = w.copy(); v = w.copy()
    for t in range(1, STEPS + 1):
        g = L2 * w
        for z, want in zip(Z, T):
            s = z @ w; q = np.exp(s - s.max()); g += z.T @ (q / q.sum() - want) / len(Z)
        m = .9 * m + .1 * g; v = .999 * v + .001 * g * g
        w -= .05 * (m / (1 - .9 ** t)) / (np.sqrt(v / (1 - .999 ** t)) + 1e-8)
    return w / scale

def report(name, cases, score, tops):
    places = [np.flatnonzero(c["y"][np.argsort(-score(c), kind="stable")]) + 1 for c in cases]
    print(f"  {name:15}", " ".join(f"top {k}: {100 * np.mean([(p <= k).any() for p in places]):.0f}%" for k in tops))

def both(what, cases, names, tops):
    fold = lambda c: hashlib.sha256(c["repo"].lower().encode()).digest()[1] % FOLDS
    weights = {k: fit([c for c in cases if fold(c) != k]) for k in range(FOLDS)}
    print(f"{what}: {len(cases)}")
    report("longest first", cases, lambda c: c["size"], tops)
    report("cross-checked", cases, lambda c: c["Z"] @ weights[fold(c)], tops)
    for name, weight in zip(names, fit(cases)): print(f'    ("{name}", {weight:.2f}),')

rows = [json.loads(line) for line in open(sys.argv[1])]; changed = json.load(open(sys.argv[2]))
files, parts = [], []
for r in rows:
    files.append(dict(repo=r["repo"], Z=shares(np.array([f["values"] for f in r["files"]], float)),
        y=np.array([f["truth"] for f in r["files"]], bool), size=np.array([f["size"] for f in r["files"]], float)))
    if len(r["truth"]) > 10: continue
    for f in r["files"]:
        lines = (changed.get(r["id"]) or {}).get(f["path"], []) if f["truth"] else []
        ranges = [(p["function"] or [None, 0, -1])[1:] for p in f.get("parts", [])]
        # Of functions in one another the innermost.
        inner = lambda n: max((i for i, (a, b) in enumerate(ranges) if a <= n <= b), key=lambda i: ranges[i][0], default=None)
        hit = {inner(n) for n in lines} - {None}
        if hit:
            X = np.array([p["values"] for p in f["parts"]], float)
            parts.append(dict(repo=r["repo"], Z=shares(X), y=np.array([i in hit for i in range(len(X))]), size=X[:, 0]))
both("Files in repositories", files, rows[0]["features"], (1, 3, 5, 10, 20, 40))
both("Functions in files with more than 8", [p for p in parts if len(p["y"]) > 8], rows[0]["partFeatures"], (1, 3, 5, 8))
