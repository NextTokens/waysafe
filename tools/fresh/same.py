#!/usr/bin/env python3
"""Of the findings that name a right file: do they describe the published flaw?

usage: same.py <run folder> <candidates.json> <out.json> <address of the model service> <model>
"""
import glob, json, re, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
RUN, CANDIDATES, OUT, URL, MODEL = sys.argv[1:]
C = {c["ghsa"]: c for c in json.load(open(CANDIDATES))}
E = {e["alphaId"]: e for e in json.load(open(f"{RUN}/sample-manifest.json"))["entries"]}
R = {r["alphaId"]: r for r in map(json.loads, filter(str.strip, open(f"{RUN}/vloc-results.jsonl"))) if r["phase"] == "a"}
# The judge confirmed this very finding, and it is one of the main ones.
def main(findings):
    place = lambda f: next((int(t[9:]) for t in f["tags"] if t.startswith("priority-")), 1)
    yes = lambda f: any(v["validator"] in ("redteam-verifier", "second-judge") and v["verdict"] == "confirmed" for v in f["validation"])
    return [f["id"] for f in sorted((f for f in findings if f["status"] != "rejected" and yes(f)), key=place)[:3]]
sink = lambda f: next((e for e in f["evidence"] if e["kind"] == "sink"), {})

def one(i):
    truth, a = set(R[i]["groundTruthFiles"]), C[E[i]["ghsaId"]]
    if not truth & set(R[i]["submittedResearcherPrimary"] or []): return dict(id=i, repo=E[i]["repoFullName"], findings=[])
    report = json.load(open([f for f in glob.glob(f"{RUN}/case-runs/{i}_phase_a/research-*.json") if "transcript" not in f][0]))
    mine = [f for f in report["findings"] if sink(f).get("file") in truth]; first = main(report["findings"])
    shown = [dict(number=n + 1, title=f["title"], place=f"{sink(f)['file']}:{sink(f).get('line')}", what=f["description"], attack=f["attackScenario"]) for n, f in enumerate(mine)]
    question = f"""A published advisory:
{a['summary']}
{a['description'][:6000]}
Files changed by the fix: {', '.join(a['files'])}

Findings of a review of the version before the fix, made without knowing the advisory:
{json.dumps(shown, indent=1)}

For each finding: does it describe the flaw of the advisory, that is the same cause in the same place, so that the published fix would also remove what the finding describes? Another flaw in the same file is "no". If the advisory lists several flaws, one of them is enough.
Answer with one JSON object only: {{"findings": [{{"number": <n>, "same": true | false, "why": "<one sentence>"}}]}}"""
    body = json.dumps({"model": MODEL, "messages": [{"role": "system", "content": "You compare reports precisely."}, {"role": "user", "content": question}]}).encode()
    text = json.load(urllib.request.urlopen(urllib.request.Request(f"{URL}/chat/completions", body, {"content-type": "application/json"}), timeout=300))["choices"][0]["message"]["content"]
    verdict = {v["number"]: v for v in json.loads(re.search(r"\{.*\}", text, re.S)[0])["findings"]}
    return dict(id=i, repo=E[i]["repoFullName"], findings=[dict(title=f["title"], file=sink(f)["file"], status=f["status"], main=f["id"] in first, same=bool(verdict.get(n + 1, {}).get("same")), why=verdict.get(n + 1, {}).get("why")) for n, f in enumerate(mine)])

with ThreadPoolExecutor(8) as pool: out = list(pool.map(one, E))
json.dump(out, open(OUT, "w"), indent=1)
after = lambda o: [f for f in o["findings"] if f["main"]]
print(RUN.split("/")[-1], "| before the judge: right file", sum(bool(o["findings"]) for o in out), ", right flaw", sum(any(f["same"] for f in o["findings"]) for o in out),
      "| after the judge: right file", sum(bool(after(o)) for o in out), ", right flaw", sum(any(f["same"] for f in after(o)) for o in out), "| of", len(out))
