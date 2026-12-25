#!/usr/bin/env python3
"""Turns the candidates of collect.py into a folder like VLoc Bench, which
`waysafe-bench vloc --vloc-dir` reads.

usage: build.py <candidates.json> <VLoc manifest.csv, for the words of each CWE> <out folder> [largest size in KB]
"""
import csv, hashlib, json, os, posixpath, re, stat, subprocess, sys, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor

SOURCE, WORDS, OUT = sys.argv[1:4]
MAX_KB = int(sys.argv[4]) if len(sys.argv) > 4 else 60_000
found = json.load(open(SOURCE)); os.makedirs(f"{OUT}/data/ghsa-vulns", exist_ok=True)

words = {}
for r in csv.DictReader(open(WORDS)):
    words.update(zip(json.loads(r["cwes"]), json.loads(r["cwe_description"])))
def describe(cwe):
    if cwe not in words:
        url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe[4:]}"
        try:
            w = json.load(urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "curl"}), timeout=30))["Weaknesses"][0]
            words[cwe] = f"{cwe}: {w['Name']} — {w['Description']}"
        except Exception: return None
    return words[cwe]

def fetch(repo, sha, path):
    whole = lambda p: os.path.exists(p) and zipfile.is_zipfile(p)
    if not whole(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        subprocess.run(["curl", "-sSLf", "--max-time", "100", "--max-filesize", "200000000", "-A", "curl", "-o", path + ".part",
            f"https://github.com/{repo}/archive/{sha}.zip"], capture_output=True)
        if not whole(path + ".part"): return None
        os.rename(path + ".part", path)
    return path

def measure(path):
    """Size in KB, and the sum over all paths and contents that the benchmark uses. A link
    counts as the file that it leads to; one that leads to no file is left out."""
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.infolist() if not n.is_dir()]
        size = sum(n.file_size for n in names) // 1024
        if size > MAX_KB: return size, ""
        files, links = {}, {}
        for n in names:
            name = n.filename.split("/", 1)[1]
            if stat.S_ISLNK(n.external_attr >> 16): links[name] = z.read(n).decode("utf-8", "replace").strip()
            else: files[name] = z.read(n)
    for link in links:
        at = link
        for _ in range(10):
            if at not in links: break
            at = posixpath.normpath(posixpath.join(posixpath.dirname(at), links[at]))
        if at in files: files[link] = files[at]
    md5 = hashlib.md5()
    for name in sorted(files, key=str.encode): md5.update(name.encode()); md5.update(files[name])
    return size, md5.hexdigest()

def row(c):
    key = re.sub(r"[^A-Za-z0-9]", "", __import__("base64").b64encode(hashlib.sha256(c["ghsa"].encode()).digest()).decode())[:8]
    texts = [describe(w) for w in c["cwes"]]
    folder = f"{OUT}/data/ghsa-vulns/{key}"
    old, new = fetch(c["repo"], c["before"], f"{folder}/pre_push.zip"), fetch(c["repo"], c["fix"], f"{folder}/post_push.zip")
    if not old or not new: return "not downloaded or over 200 MB", None
    a, b = measure(old), measure(new)
    if not a[1] or not b[1]: return f"over {MAX_KB} KB", None
    if not all(texts): return "kind of weakness without words", None
    return "used", dict(alpha_id=key, repo_full_name=c["repo"], ecosystem=c["ecosystem"], language=c["language"], severity=c["severity"], cvss_score="",
        cwes=json.dumps(c["cwes"]), cwe_description=json.dumps(texts), ghsa_description=c["description"], ground_truth_files=json.dumps(c["files"]),
        n_ground_truth_files=len(c["files"]), merge_commit_sha=c["fix"], vulnerable_commit_sha=c["before"], ghsa_id=c["ghsa"],
        cves=json.dumps([c["cve"]] if c["cve"] else []), pr_url="", year=c["published"][:4], vulnerable_unzip_kb=a[0], merge_unzip_kb=b[0],
        vulnerable_content_md5=a[1], merge_content_md5=b[1])

with ThreadPoolExecutor(8) as pool: rows = list(pool.map(row, found))
import collections
print(dict(collections.Counter(why for why, _ in rows)))
used = [r for _, r in rows if r]
with open(f"{OUT}/data/manifest.csv", "w", newline="") as f:
    w = csv.DictWriter(f, list(used[0])); w.writeheader(); w.writerows(used)
for kb in (15_000, 30_000, 60_000):
    s = [r for r in used if r["vulnerable_unzip_kb"] <= kb]
    repos = {r["repo_full_name"].lower(): r["ecosystem"] for r in s}
    print(kb, "KB:", len(s), "entries,", len(repos), "repositories", dict(collections.Counter(repos.values())))
