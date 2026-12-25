#!/usr/bin/env python3
"""Scores entries of RealVuln on the same repositories. A repository without a result counts
as missed, as in the benchmark.

usage: compare.py <Real-Vuln-Benchmark> <file with one repository per line, or "all"> [slug...]
"""
import collections, sys
from pathlib import Path
bench = Path(sys.argv[1]).resolve(); sys.path.insert(0, str(bench))
from parsers import get_parser  # noqa: E402
from scorer.matcher import load_ground_truth, match_findings  # noqa: E402
names = sorted(d.name for d in (bench / "ground-truth").iterdir()) if sys.argv[2] == "all" else Path(sys.argv[2]).read_text().split()
slugs = sys.argv[3:] or sorted({d.name for n in names for d in (bench / "scan-results" / n).glob("*") if d.is_dir()})
rows = []
for slug in slugs:
    total, done = collections.Counter(), 0
    for name in names:
        truth = load_ground_truth(str(bench / "ground-truth" / name / "ground-truth.json")); found = []
        files = sorted((bench / "scan-results" / name / slug).glob("*.json")) if (bench / "scan-results" / name / slug).exists() else []
        files = [f for f in files if f.name in ("results.json", "run-1.json", "results-r1.json")]
        if files:
            try: found = get_parser(slug, repo_slug=name).parse(str(files[0]))
            except TypeError: found = get_parser(slug).parse(str(files[0]))
            done += 1
        total.update(m.classification for m in match_findings(found, truth))
    t, f, n = total["TP"], total["FP"], total["FN"]
    rows.append((1000 * t / max(1, 10 * t + f + 9 * n), slug, done, t, f, n))
print(f"{'F3':>5}  {'recall':>6} {'prec.':>5}  repos  entry")
for f3, slug, done, t, f, n in sorted(rows, reverse=True): print(f"{f3:5.1f}  {100 * t / max(1, t + n):5.0f}% {100 * t / max(1, t + f):4.0f}%  {done:3}/{len(names)}  {slug}")
