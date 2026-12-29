"""Answers like the Messages API of Anthropic, so that a check with a model costs nothing.

usage: stand_in.py <port>

It finds one flaw in each line that calls `system` or `execute`, and confirms what it is asked about.
"""
import http.server
import json
import re
import sys


def answer(question):
    if '{"keep"' in question:
        return {"keep": [{"report": int(n)} for n in re.findall(r"^(\d+)\. CWE", question, re.M)]}
    if '{"order"' in question:
        return {"order": [{"report": int(n)} for n in re.findall(r"^(\d+)\. ", question, re.M)]}
    if "Another reviewer reports this flaw" in question:
        return {"decision": "confirmed", "likelihood": 80, "reason": "Made up."}
    file, flaws = None, []
    for line in question.partition("Files under review:")[2].splitlines():
        if line.startswith("=== "):
            file = line[4:]
        elif found := re.match(r"(\d+): .*\b(system|execute)\(", line):
            command = found[2] == "system"
            flaws.append({
                "file": file, "line": int(found[1]), "cwe": 78 if command else 89, "certainty": 80,
                "title": "Made up", "input": "Made up.", "why": "Made up.", "fix": "Made up.",
                "severity": "high" if command else "medium"})
    return {"flaws": flaws}


class Service(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["content-length"])))
        text = json.dumps(answer(asked["messages"][0]["content"][0]["text"]))
        reply = json.dumps({
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 1000, "output_tokens": 100}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Service).serve_forever()
