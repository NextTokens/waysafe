"""Starts the control page, scans a small project through it as a browser does, and checks the result.

usage: smoke_page.py <waysafe> <folder to scan> <number of findings>
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

program, project, expected = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), int(sys.argv[3])


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


web = urllib.request.build_opener(Stay, urllib.request.ProxyHandler({}))


def get(address, cookie=None, body=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"content-type": "application/json", "origin": address[: address.index("/", 8)]}
    if cookie:
        headers["cookie"] = cookie
    try:
        return web.open(urllib.request.Request(address, data, headers), timeout=30)
    except urllib.error.HTTPError as answer:
        return answer


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
    page = subprocess.Popen([program, "ui", "--no-open", "--port", "0", "--data", data], stdout=subprocess.PIPE, text=True)
    try:
        link = next(found[0] for line in page.stdout if (found := re.search(r"http://\S+", line)))
        base = link[: link.index("/", 8)]
        assert get(f"{base}/api/state").status in (401, 403), "the page answers without its key"
        cookie = get(link).headers["set-cookie"].split(";")[0]
        started = json.load(get(f"{base}/api/start/scan", cookie, {"folder": project}))
        assert "id" in started, started
        for _ in range(120):
            run = json.load(get(f"{base}/api/runs/{started['id']}", cookie))
            if run["status"] not in ("running", "waiting"):
                break
            time.sleep(0.5)
        findings = (run.get("report") or {}).get("findings") or []
        print("page:", run["status"], len(findings), "findings", [f["category"] for f in findings])
        assert run["status"] == "finished" and len(findings) == expected, json.dumps(run)[:2000]
    finally:
        page.kill()
        page.wait()
