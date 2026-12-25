"""Scores result files with RealVuln's own program, and puts them into its published ranking.

usage: realvuln.py <RealVuln> <folder with the results> <slug> <projects> <known projects>

Both lists are separated by commas. A project without a result counts as missed. Reads only,
and prints one JSON object.
"""
import copy
import json
import sys
from pathlib import Path

bench, scans, slug = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
names, known = ([name for name in text.split(",") if name] for text in sys.argv[4:6])
sys.path.insert(0, str(bench))

import build_site  # noqa: E402
import dashboard  # noqa: E402
from private_score_overlay import apply_private_receipts  # noqa: E402
from scorer.matcher import DEFAULT_MATCHER  # noqa: E402


def read(path):
    return json.loads((bench / path).read_text(encoding="utf-8"))


truth = bench / "ground-truth"
grid = dashboard.score_all(dashboard.discover_repos(truth), [slug], truth, scans, read("config/cwe-families.json"))


def score(projects):
    """The benchmark's sums, in which a project without a result is missed."""
    all_of_them = dashboard.compute_aggregates({name: grid[name] for name in projects}, [slug], truth)
    return {key: all_of_them[slug]["strict_micro"][key] for key in ("tp", "fp", "fn", "precision", "recall", "f3_score")}


data = read("reports/dashboard.json")
data.pop("grid", None)  # Large, and not needed.
tabs, _, _ = dashboard.compute_tab_aggregates(grid, [slug], truth)
for tab, entries in tabs.items():
    data["tab_aggregates"][tab].update(entries)
# A copy: the private projects are added to both.
data["aggregates"][slug] = copy.deepcopy(tabs["all"][slug])
data = apply_private_receipts(data, read("reports/private-score-launch.json"))
build_site.SCANNER_META[slug] = ("WaySafe", "sec", slug)

rankings = []
for tab, label in [*data["languages"].items(), ("all", "All languages")]:
    rows = build_site.scanners_from_aggregates(data["tab_aggregates"][tab], len(data["tab_repos"][tab]), data["languages"])
    place = next((at for at, row in enumerate(rows, 1) if row["slug"] == slug), None)
    # Too few projects of a language give no place.
    if place:
        rankings.append({"tab": tab, "label": label, "place": place, "of": len(rows),
                         "rows": [{"name": row["name"], "by": row["ver"], "f3": row["f3s"], "own": row["slug"] == slug} for row in rows]})

fresh = [name for name in names if name not in known]
print(json.dumps({
    "matcher": DEFAULT_MATCHER,
    "rankingFrom": str(data.get("generated_at", ""))[:10],
    "all": score(names),
    "fresh": score(fresh) if fresh and len(fresh) < len(names) else None,
    "projects": {name: score([name]) for name in names},
    "rankings": rankings,
}))
