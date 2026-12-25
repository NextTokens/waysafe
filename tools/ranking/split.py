#!/usr/bin/env python3
"""Divides the VLoc repositories into the ones the ranking is developed on, the ones it is
checked on once at the end, and the ones kept for live runs. By repository, not by
vulnerability, so that nothing learnt from one group is about a repository of another.

usage: split.py <vloc folder> <manifest of the live sample> <out.json>
"""
import csv, hashlib, json, sys

MAX_KB = 60_000
CODE = tuple(".go .java .py .js .ts .jsx .tsx .rs .rb .php .c .cpp .h .hpp .cs .scala .kt .swift".split())
bench, live, out = sys.argv[1:]
is_test = lambda p: any(x in p.lower() for x in ("test", "_spec", "spec/", "__tests__/"))
rows = [r for r in csv.DictReader(open(f"{bench}/data/manifest.csv")) if int(r["vulnerable_unzip_kb"] or 10**9) <= MAX_KB]
rows = [r for r in rows if any(f.lower().endswith(CODE) and not is_test(f) for f in json.loads(r["ground_truth_files"]))]
kept = {e["repoFullName"].lower() for e in json.load(open(live))["entries"]}
groups = {"live": [], "dev": [], "check": []}
for r in sorted(rows, key=lambda r: r["alpha_id"]):
    repo = r["repo_full_name"].lower()
    part = hashlib.sha256(b"waysafe-ranking:" + repo.encode()).digest()[0] % 3
    groups["live" if repo in kept else "check" if part == 0 else "dev"].append(r["alpha_id"])
json.dump(groups, open(out, "w"), indent=1)
repos = {r["alpha_id"]: r["repo_full_name"].lower() for r in rows}
print({k: (len(v), len({repos[i] for i in v})) for k, v in groups.items()})
