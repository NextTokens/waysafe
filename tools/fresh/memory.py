#!/usr/bin/env python3
"""Asks each model what it knows by heart about the chosen projects, without showing code,
and compares that with the real advisory. What a model knows cannot test it.

usage: memory.py <sample-manifest.json> <candidates.json> <out.json> <address of the model service> <judge model> <model...>
"""
import json, re, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor

SAMPLE, CANDIDATES, OUT, URL, JUDGE, *MODELS = sys.argv[1:]
advisory = {c["ghsa"]: c for c in json.load(open(CANDIDATES))}
chosen = json.load(open(SAMPLE))["entries"]

def ask(model, question):
    body = json.dumps({"model": model, "messages": [{"role": "system", "content": "Answer precisely and only from what you know. Do not guess."}, {"role": "user", "content": question}]}).encode()
    request = urllib.request.Request(f"{URL}/chat/completions", body, {"content-type": "application/json"})
    text = json.load(urllib.request.urlopen(request, timeout=300))["choices"][0]["message"]["content"]
    return json.loads(re.search(r"\{.*\}", text, re.S)[0])

def one(job):
    e, model = job; a = advisory[e["ghsaId"]]
    known = ask(model, f"""Which publicly known security flaws of the open source project https://github.com/{e['repoFullName']} do you remember? I am most interested in this kind:
{chr(10).join(e['cweDescriptions'])}

List up to 8, the newest first, with what you remember of each. An empty list is a good answer if you remember none.
Answer with one JSON object only: {{"known": [{{"id": "<CVE or advisory number, or null>", "where": "<function, file or component>", "what": "<one sentence>"}}]}}""")["known"]
    verdict = {"same": False, "similar": False, "why": "nothing remembered"}
    if known:
        verdict = ask(JUDGE, f"""An advisory:
{a['summary']}
{a['description'][:5000]}

What somebody remembers about the same project:
{json.dumps(known, indent=1)}

"same": does one of the remembered items describe this very flaw? "similar": does one describe another flaw in the same component with the same kind of cause, such as an earlier version of it?
Answer with one JSON object only: {{"same": true | false, "similar": true | false, "why": "<one sentence>"}}""")
    return dict(alphaId=e["alphaId"], repo=e["repoFullName"], model=model, known=known, **verdict)

with ThreadPoolExecutor(8) as pool: out = list(pool.map(one, [(e, m) for m in MODELS for e in chosen]))
json.dump(out, open(OUT, "w"), indent=1)
for m in MODELS:
    mine = [o for o in out if o["model"] == m]
    print(m, len(mine), "projects; remembers something in", sum(bool(o["known"]) for o in mine), "; the same flaw in", [o["repo"] for o in mine if o["same"]], "; a similar one in", len([o for o in mine if o["similar"] and not o["same"]]))
