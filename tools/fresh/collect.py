#!/usr/bin/env python3
"""Lists vulnerabilities that became public after a given day, as candidates for a benchmark
that a model cannot know from its training. Reads GitHub's public advisory database with
`gh`. Everything is decided by the rules below; nobody looks at a flaw to choose it.

usage: collect.py <first day> <out.json> [--ecosystems go,npm,…] [--several] [--without <candidates.json>]

--several takes only advisories whose fix is several different commits. If each is on top of
the one before: the version before the first and the one after the last, and all files that
they changed. Otherwise the one commit that changes all files that any of them changes. --without leaves out projects that are in another list.

An advisory is a candidate if
- GitHub reviewed it, it was published on or after the first day, and it is not withdrawn;
- it names exactly one commit of the project's own repository as the fix, or several that
  change the same code files (the same fix for several releases: the first one counts), or no
  commit and exactly one pull request that was merged;
- that commit was written and committed on or after the first day;
- the fix changes 1 to 10 code files that are no tests, and at least one existed before.
"""
import json, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

FIRST, OUT = sys.argv[1:3]
option = lambda name: sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None
SEVERAL = "--several" in sys.argv
WITHOUT = {c["repo"].lower() for c in json.load(open(option("--without")))} if option("--without") else set()
ECOSYSTEMS = {"go": "Go", "npm": "JavaScript", "pip": "Python", "maven": "Java", "rust": "Rust"}
if option("--ecosystems"):
    names = {**ECOSYSTEMS, "composer": "PHP", "rubygems": "Ruby", "nuget": "C#"}
    ECOSYSTEMS = {e: names[e] for e in option("--ecosystems").split(",")}
# As in VLoc Bench's own scoring.py.
CODE = tuple(".go .java .py .js .ts .jsx .tsx .rs .rb .php .c .cpp .h .hpp .cs .scala .kt .swift".split())
is_test = lambda p: any(x in p.lower() for x in ("test", "_spec", "spec/", "__tests__/"))

def api(path, pages=False):
    out = subprocess.run(["gh", "api", *(["--paginate"] if pages else []), path], capture_output=True, text=True)
    if out.returncode: return None
    if not pages: return json.loads(out.stdout)
    # One list after the other, or one for all, depending on the version of gh.
    all_, at, text = [], 0, out.stdout.strip()
    while at < len(text):
        page, at = json.JSONDecoder().raw_decode(text, at)
        all_ += page
        while at < len(text) and text[at].isspace(): at += 1
    return all_

def advisories(ecosystem):
    found = api(f"/advisories?type=reviewed&ecosystem={ecosystem}&published=%3E%3D{FIRST}&per_page=100", True)
    if found is None: sys.exit(f"GitHub did not answer for {ecosystem}.")
    return [(ecosystem, a) for a in found]

def candidate(item):
    ecosystem, a = item
    why = lambda text: (text, None)
    if a["withdrawn_at"]: return why("withdrawn")
    home = re.search(r"github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?$", a["source_code_location"] or "")
    if not home: return why("no repository on GitHub")
    repo = home[1]
    if repo.lower() in WITHOUT: return why("project of the other list")
    own = lambda kind, what: {m[1] for r in a["references"] if (m := re.match(rf"https://github\.com/{re.escape(repo)}/{kind}/({what})\b", r, re.I))}
    commits, pulls = own("commit", "[0-9a-f]{7,40}"), own("pull", r"\d+")
    if commits: shas = sorted(commits)
    elif len(pulls) == 1:
        pull = api(f"/repos/{repo}/pulls/{pulls.pop()}")
        if not pull or not pull.get("merged_at"): return why("pull request not merged")
        shas = [pull["merge_commit_sha"]]
    else: return why("several pull requests" if pulls else "no fix named")
    if len(shas) > 12: return why("many commits")
    read = [api(f"/repos/{repo}/commits/{sha}") for sha in shas]
    if not all(c and c["parents"] for c in read): return why("commit not readable")
    code = lambda c: [f for f in c.get("files", []) if f["filename"].lower().endswith(CODE) and not is_test(f["filename"])]
    read = [c for c in read if code(c)] or read[:1]
    is_several = len({frozenset(f["filename"] for f in code(c)) for c in read}) > 1
    if is_several != SEVERAL: return why("several different commits" if is_several else "one fix")
    read.sort(key=lambda c: c["commit"]["committer"]["date"])
    c, before = read[0], read[0]["parents"][0]["sha"]
    if SEVERAL:
        for old, new in zip(read, read[1:]):
            between = api(f"/repos/{repo}/compare/{old['sha']}...{new['sha']}?per_page=1")
            if not between or between["status"] != "ahead" or between["ahead_by"] > 100: break
        else: between = None
        if between:
            # Not one after the other, so for several releases. One of them must change
            # every file that any of them changes, and is then the whole fix.
            sets = [{f["filename"] for f in code(x)} for x in read]
            whole = [x for x, files in zip(read, sets) if files == set().union(*sets)]
            if not whole: return why("no commit is the whole fix")
            c, before = whole[0], whole[0]["parents"][0]["sha"]
        else:
            files = {f["filename"]: f for x in read for f in x.get("files", [])}
            c = {**read[-1], "files": list(files.values())}
    dates = [c["commit"][who]["date"][:10] for who in ("author", "committer")]
    if min([*dates, *(x["commit"]["author"]["date"][:10] for x in read)]) < FIRST: return why("fix is older")
    changed = code(c)
    if not 1 <= len(changed) <= 10: return why("no code file changed" if not changed else "more than 10 files changed")
    if all(f["status"] == "added" for f in changed): return why("only new files")
    if not a["cwes"]: return why("no kind of weakness given")
    return "candidate", dict(ghsa=a["ghsa_id"], cve=a["cve_id"], repo=repo, ecosystem=ecosystem, language=ECOSYSTEMS[ecosystem],
        severity=a["severity"], published=a["published_at"][:10], fixed=dates, cwes=[w["cwe_id"] for w in a["cwes"]],
        summary=a["summary"], description=a["description"], fix=c["sha"], before=before, files=[f["filename"] for f in changed])

with ThreadPoolExecutor(8) as pool:
    everything = [x for part in pool.map(advisories, ECOSYSTEMS) for x in part]
    # One advisory can belong to several ecosystems.
    once = list({a["ghsa_id"]: (e, a) for e, a in reversed(everything)}.values())
    results = list(pool.map(candidate, once))
import collections
print(len(once), "advisories:", dict(collections.Counter(why for why, _ in results).most_common()))
found = sorted((c for _, c in results if c), key=lambda c: c["ghsa"])
print(len(found), "candidates in", len({c["repo"].lower() for c in found}), "repositories,", dict(collections.Counter(c["ecosystem"] for c in found)))
json.dump(found, open(OUT, "w"), indent=1)
