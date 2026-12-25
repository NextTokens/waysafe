#!/usr/bin/env python3
"""Which lines of the vulnerable files the fix changed.

usage: changed.py <vloc folder> <split.json> <out.json>
"""
import csv, difflib, json, sys, zipfile
from concurrent.futures import ProcessPoolExecutor

bench, split, out = sys.argv[1:]
wanted = {i for name, ids in json.load(open(split)).items() if name != "live" for i in ids}

def read(archive, paths):
    found = {}
    with zipfile.ZipFile(archive) as z:
        for name in z.namelist():
            path = name.split("/", 1)[-1]
            if path in paths: found[path] = z.read(name).decode("utf-8", "replace").split("\n")
    return found

def changed(row):
    paths = set(json.loads(row["ground_truth_files"])); folder = f"{bench}/data/ghsa-vulns/{row['alpha_id']}"
    try: old, new = read(f"{folder}/pre_push.zip", paths), read(f"{folder}/post_push.zip", paths)
    except (OSError, zipfile.BadZipFile): return row["alpha_id"], None
    result = {}
    for path, a in old.items():
        b = new.get(path, []); lines = set()
        for kind, i1, i2, _, _ in difflib.SequenceMatcher(None, a, b, autojunk=len(a) > 5000).get_opcodes():
            # What was put in belongs to the lines around it.
            if kind != "equal": lines |= set(range(i1 + 1, i2 + 1)) if i2 > i1 else {max(i1, 1), min(i1 + 1, len(a))}
        result[path] = sorted(lines)
    return row["alpha_id"], result

if __name__ == "__main__":
    rows = [r for r in csv.DictReader(open(f"{bench}/data/manifest.csv")) if r["alpha_id"] in wanted]
    with ProcessPoolExecutor() as pool: done = dict(pool.map(changed, rows, chunksize=4))
    json.dump(done, open(out, "w")); print(len(done), "of which unreadable", sum(v is None for v in done.values()))
