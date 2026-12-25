# Accuracy corpus: positive cases. Each `# @expect <category>` marker sits on
# the line immediately before the vulnerable sink line.
import os
import pickle
import shlex
import subprocess
from flask import request, render_template_string
from pathlib import Path


def command_system():
    cmd = request.args.get("cmd")
    # @expect command_injection
    os.system("ls " + cmd)


def command_shell_true():
    target = request.form.get("target")
    # @expect command_injection
    subprocess.run("du -sh " + target, shell=True)


def code_eval():
    expr = request.args.get("expr")
    # @expect code_injection
    eval(expr)


def sql_concat(conn):
    name = request.form.get("name")
    # @expect sql_injection
    conn.execute("SELECT * FROM users WHERE name = '" + name + "'")


def path_read_text():
    requested = request.args.get("f")
    # @expect path_traversal
    return Path(requested).read_text()


def deserialize_pickle():
    payload = request.data
    # @expect unsafe_deserialization
    pickle.loads(payload)


def template_string():
    greeting = request.args.get("greeting")
    # @expect template_injection
    return render_template_string(greeting)


# @expect command_injection
handler = lambda: os.system("ping " + request.args.get("host"))


def shlex_does_not_sanitize_sql(conn):
    name = shlex.quote(request.args.get("name"))
    # @expect sql_injection
    conn.execute("SELECT * FROM users WHERE name = " + name)


def shlex_does_not_sanitize_ssti():
    tpl = shlex.quote(request.args.get("tpl"))
    # @expect template_injection
    return render_template_string(tpl)


def shlex_does_not_sanitize_path():
    filename = shlex.quote(request.args.get("f"))
    # @expect path_traversal
    return open("/var/data/" + filename)


def subprocess_tainted_executable():
    binary = request.args.get("bin")
    # @expect command_injection
    subprocess.run([binary, "--version"])


def post_branch_taint(flag):
    cmd = "echo ok"
    if flag:
        cmd = request.args.get("cmd")
    # @expect command_injection
    os.system(cmd)
