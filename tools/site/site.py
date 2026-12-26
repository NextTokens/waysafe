"""The website, which GitHub Pages shows.

usage: site.py build <folder>      puts it together: the start page, and the control page as a demo
       site.py demo <waysafe>      makes site/demo.json again, after a change of the control page

The demo is the real control page. Only its answers are stored ones: `demo` lets the program check
the invented project in paper-shop/ with a scripted model, so it costs nothing and nothing leaves
this computer.
"""
import http.server
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SITE, DESK, SHOP = ROOT / "site", ROOT / "crates/waysafe-desk/assets", HERE / "paper-shop"

# What the scripted model finds, the most important first: file, line of the flaw, line where the
# value comes in, and what it says about it. Then what it says as the judge.
FLAWS = [
    ("shop/invoices.py", "return send_file(path)", 'name = request.args["file"]', {
        "title": "Customers can download any file of the server", "cwe": 22, "severity": "high", "certainty": 95,
        "input": "Any customer opens /invoice?file=../../../etc/passwd",
        "why": "The name of the file comes from the address and is joined to the folder of the invoices. Nothing checks that the result is still in this folder. With ../ or a full path the page sends any file that the server can read.",
        "fix": "Use send_from_directory, which refuses names that lead out of the folder, and check that the invoice belongs to the customer."},
     ("confirmed", 96, "os.path.join keeps ../ and takes a full path as it is, and send_file opens whatever it gets. The login does not help, because every customer has one.")),
    ("shop/orders.py", 'return render_template("print.html", order=order)', "def printed(number):", {
        "title": "Customers can print the orders of others", "cwe": 639, "severity": "high", "certainty": 90,
        "input": "A customer opens /orders/1001/print with the number of an order that is not theirs",
        "why": "The order page compares the customer of the order with the one who is logged in. The page for printing loads the same order and forgets this check. So names, addresses and orders of all customers can be read by counting up the number.",
        "fix": "Load the order in one function that both pages use and that also compares the customer."},
     ("confirmed", 94, "show() has the check in line 13 and printed() does not. Both take the number from the address. The change log says that this was fixed, but only for one of the two pages.")),
    ("shop/search.py", 'rows = g.db.execute(query, (f"%{words}%",)).fetchall()', 'order = request.args.get("sort", "name")', {
        "title": "The sort order goes into the database query unchecked", "cwe": 89, "severity": "high", "certainty": 92,
        "input": "/search?sort=(CASE WHEN (SELECT admin FROM customers LIMIT 1) THEN name ELSE price END)",
        "why": "The words to search for are passed as a value, but the sort order is written into the text of the query. Whoever sets it can ask the database about other tables, one yes or no at a time.",
        "fix": "Take the sort order from a fixed list of columns."},
     ("confirmed", 93, "The value reaches the query without any check, and a CASE in ORDER BY is valid in SQLite. No login is needed.")),
    ("shop/accounts.py", "code = str(random.randint(100000, 999999))", 'mail = request.form["mail"]', {
        "title": "The code for a new password can be guessed", "cwe": 338, "severity": "medium", "certainty": 75,
        "input": "Many requests to /forgot, then trying codes",
        "why": "random is made for games, not for secrets: whoever sees some of its numbers can work out the next ones. Six digits are also few, and the code never ends.",
        "fix": "Use secrets.token_urlsafe, and let the code end after a few minutes and a few attempts."},
     ("confirmed", 74, "The numbers can be predicted. How easy it is depends on the page that takes the code, which is not part of this project.")),
    ("shop/accounts.py", 'return redirect(request.args.get("next") or "/")', 'return redirect(request.args.get("next") or "/")', {
        "title": "The login can lead to another website", "cwe": 601, "severity": "low", "certainty": 60,
        "input": "A link to /login?next=https://paper-sh0p.example",
        "why": "After the login the page goes to the address in the link, also if that is another website. It can look like the shop and ask for the password once more.",
        "fix": "Only go to addresses that begin with a single slash."},
     ("inconclusive", 45, "It works, but it needs a link from somebody else and gives away nothing by itself.")),
    ("shop/pictures.py", 'subprocess.run(["convert", FOLDER / name, "-resize", "800x", FOLDER / f"small-{name}"], check=True)', 'picture = request.files["picture"]', {
        "title": "A command gets the name of an uploaded file", "cwe": 78, "severity": "medium", "certainty": 55,
        "input": "A picture with a name like ; id .png",
        "why": "The name of the uploaded file becomes a part of the command that makes the picture smaller.",
        "fix": "Give the file a name of your own."},
     ("rejected", 6, "The command is a list and runs without a shell, so ; and spaces mean nothing. secure_filename also removes such characters, and only the owner of the shop can upload pictures.")),
]
# What the owner of the demo has done with them: a new state with a note, or a step before the report.
FOLLOWED = {
    0: [("update", {"state": "real", "note": "Opened /invoice?file=../../../etc/hostname on my test server and got the name of the server."}),
        ("check", {"step": "confirmed", "who": "Robin, who runs our servers", "text": "We opened the page on a test server with a name outside of the folder and got that file. There is no other check on the way."}),
        ("current", {"version": "The version that the shop runs today"}),
        ("check", {"step": "unknown", "text": "It is not in the change log of the shop, and there is no open report about it."}),
        ("check", {"step": "rules", "text": "By mail to the owner of the shop, who has asked for it"}),
        ("check", {"step": "approved"}),
        ("update", {"state": "reported", "note": "Sent to the shop in private."})],
    1: [("update", {"state": "real", "note": "Tried it with two test customers. The address of the other one is on the page."}),
        ("check", {"step": "confirmed", "who": "Robin, who runs our servers", "text": "With two test customers, one could print the order of the other. The page before it has the check, this one does not."}),
        ("current", {"version": "The version that the shop runs today"})],
}
# The browser refuses to connect the demo with any other address.
LOCK = """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:">"""
# Where the second opinion, from another model, is not the same.
SECOND = {3: ("rejected", 35, "The numbers can be predicted only by somebody who sees many of them, and they go out by mail. What counts is how often a code can be tried, and that page is not shown here.")}
HAIKU = {"name": "claude-haiku-5-5", "label": "Haiku 5.5", "input": 0.1, "output": 0.5}
SONNET = {"name": "claude-sonnet-5-6", "label": "Sonnet 5.6", "input": 2.0, "output": 10.0}


def line_of(file, text):
    lines = [line.strip() for line in (SHOP / file).read_text().splitlines()]
    assert lines.count(text) == 1, f"{file}: {text}"
    return lines.index(text) + 1


def answer(question, model):
    """What the scripted model says to a question of WaySafe."""
    asked = re.search(r"File under review: (\S+)", question)
    if asked:
        flaws = [{**about, "line": line_of(file, at), "entry": line_of(file, entry)} for file, at, entry, about, _ in FLAWS if file == asked[1]]
        return {"flaws": flaws}
    if "but only" in question:
        return {"choose": [{"file": file, "check": ""} for file in dict.fromkeys(flaw[0] for flaw in FLAWS)]}
    if '{"order"' in question:
        numbers = {title.strip(): int(number) for number, title in re.findall(r"^(\d+)\. (.*) \(\S+:\d+: ", question, re.M)}
        return {"order": [{"report": numbers[about["title"]], "why": "Who can use it, and what they gain."} for _, _, _, about, _ in FLAWS]}
    for number, (file, at, _, _, first) in enumerate(FLAWS):
        if f"in {file}, line {line_of(file, at)}" in question:
            decision, likelihood, reason = SECOND.get(number, first) if model == SONNET["name"] else first
            return {"decision": decision, "likelihood": likelihood, "reason": reason}
    raise ValueError(question[:300])


class Model(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        content = body["messages"][0]["content"]
        question = content if isinstance(content, str) else "".join(part["text"] for part in content)
        said = json.dumps(answer(question, body["model"]))
        size = len(json.dumps(body))
        reply = json.dumps({
            "id": "x", "type": "message", "role": "assistant", "content": [{"type": "text", "text": said}], "stop_reason": "end_turn",
            "usage": {"input_tokens": size // 3, "output_tokens": len(said) // 3 + 700}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_):
        pass


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def demo(program):
    model = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    web = urllib.request.build_opener(Stay, urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory() as work:
        project, data = pathlib.Path(work, "paper-shop"), pathlib.Path(work, "data")
        shutil.copytree(SHOP, project)
        data.mkdir()
        claude = {"id": "claude", "name": "Claude API", "provider": "anthropic", "baseUrl": f"http://127.0.0.1:{model.server_port}",
                  "keyName": "ANTHROPIC_KEY", "reasoning": "medium", "models": [HAIKU, SONNET], "note": "Paid by use."}
        own = {"id": "own", "name": "A model on this computer", "provider": "openai-compatible", "baseUrl": "http://localhost:11434/v1",
               "models": [{"name": "qwen3.8:32b", "label": "Qwen 3.8, on this computer"}]}
        (data / "settings.json").write_text(json.dumps({"connections": [claude, own]}))
        (data / "keys.env").write_text("ANTHROPIC_KEY=scripted\n")
        page = subprocess.Popen([program, "ui", "--no-open", "--port", "0", "--data", data], stdout=subprocess.PIPE, text=True)
        try:
            link = next(found[0] for line in page.stdout if (found := re.search(r"http://\S+", line)))
            base = link[: link.index("/", 8)]
            headers = {"content-type": "application/json", "origin": base}

            def text(path, body=None):
                body = None if body is None else json.dumps(body).encode()
                return web.open(urllib.request.Request(base + path, body, headers), timeout=30).read().decode()

            def ask(path, body=None):
                return json.loads(text("/api/" + path, body))

            try:
                web.open(link)
            except urllib.error.HTTPError as moved:
                headers["cookie"] = moved.headers["set-cookie"].split(";")[0]

            def finished(what, body):
                run = ask("start/" + what, {"folder": str(project), **body})["id"]
                while ask("runs/" + run)["status"] in ("running", "waiting"):
                    time.sleep(0.2)
                return run

            haiku, sonnet = ({"connection": "claude", "model": model["name"]} for model in (HAIKU, SONNET))
            runs = [finished("scan", {}), finished("review", {"reviewer": haiku, "judge": haiku, "files": 15, "hunt": True})]
            report = ask("runs/" + runs[1])["report"]
            verdicts = {finding["title"]: finding["judge"]["verdict"] for finding in report["findings"]}
            assert verdicts == {about["title"]: said[0] for _, _, _, about, said in FLAWS}, verdicts
            entries = {entry["title"]: entry["id"] for entry in ask("state")["log"]}
            runs += ask("log/opinion", {"entries": list(entries.values()), "judge": sonnet})["runs"]
            while ask("runs/" + runs[2])["status"] in ("running", "waiting"):
                time.sleep(0.2)
            agree = {entry["title"]: entry["opinions"][0]["verdict"] for entry in ask("state")["log"]}
            assert list(agree.values()).count("confirmed") == 3, agree
            for number, steps in FOLLOWED.items():
                for what, body in steps:
                    ask(f"log/{entries[FLAWS[number][3]['title']]}/{what}", body)
            stored = {
                "state": ask("state"),
                "runs": {run: ask("runs/" + run) for run in runs},
                "output": {run: ask(f"runs/{run}/log")["text"] for run in runs},
                "entries": {entry: ask("log/" + entry) for entry in entries.values()},
                "drafts": {entry: text(f"/api/log/{entry}/report") for entry in entries.values()},
            }
        finally:
            page.terminate()
            page.wait()
        out = json.dumps(stored, ensure_ascii=False, indent=1)
        out = out.replace(str(project), "/home/me/paper-shop").replace(f"http://127.0.0.1:{model.server_port}", "https://api.anthropic.com")
        out = out.replace(f"127.0.0.1:{model.server_port}", "api.anthropic.com").replace(str(data), "/home/me/.local/share/waysafe")
    left = [word for word in (work, str(ROOT), str(pathlib.Path.home())) if word in out]
    assert not left, f"private folders in the demo: {left}"
    (SITE / "demo.json").write_text(out + "\n")
    print(f"site/demo.json: {len(out) // 1000} KB, {len(report['findings'])} findings")


def build(folder):
    out = pathlib.Path(folder)
    if out.exists():
        # Only an earlier website is replaced.
        assert (out / "demo/demo.js").is_file(), f"{out} is there already and is not the website"
        shutil.rmtree(out)
    shutil.copytree(SITE, out, ignore=shutil.ignore_patterns("demo*", "realvuln.json"))
    (out / "demo").mkdir()
    page = (DESK / "index.html").read_text()
    script = '<script src="desk.js" defer></script>'
    assert script in page
    page = page.replace(script, '<script src="demo.js"></script>\n' + script).replace("<title>WaySafe</title>", f"<title>WaySafe demo</title>\n{LOCK}")
    (out / "demo/index.html").write_text(page)
    for file in ("desk.css", "desk.js"):
        shutil.copy(DESK / file, out / "demo")
    for file in ("demo.js", "demo.json", "realvuln.json"):
        shutil.copy(SITE / file, out / "demo")
    print("\n".join(f"{file.stat().st_size:8} {file.relative_to(out)}" for file in sorted(out.rglob("*")) if file.is_file()))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("build", "demo"):
        sys.exit(__doc__)
    {"build": build, "demo": demo}[sys.argv[1]](sys.argv[2])
