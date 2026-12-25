# Accuracy corpus: negative cases (safe lookalikes). This file must produce
# zero findings.
import os
import shlex
import subprocess
import yaml
from flask import request


def constant_command():
    os.system("git status --short")


def parameterized_sql(conn):
    conn.execute("SELECT * FROM users WHERE id = ?", (request.args.get("id"),))


def safe_yaml_loader():
    return yaml.load(request.data, Loader=yaml.SafeLoader)


def shlex_quoted_shell():
    target = request.args.get("d")
    subprocess.run("ls " + shlex.quote(target), shell=True)


def non_database_query_object(cache):
    return cache.query(request.args.get("key"))


def int_cast_eval():
    return eval(int(request.args.get("count")))


def safe_path_constant(base):
    return (base / "static" / "fixed.txt").read_text()


def safe_reassignment():
    x = request.args.get("count")
    x = int(x)
    os.system(str(x))


def sibling_branch_no_leak(flag):
    cmd = "git status"
    if flag:
        cmd = request.args.get("cmd")
    else:
        os.system(cmd)


def positional_safe_yaml_loader():
    return yaml.load(request.data, yaml.SafeLoader)


def subprocess_fixed_executable():
    subprocess.run(["ls", request.args.get("d")])


def non_path_open(webbrowser):
    webbrowser.open(request.args.get("url"))
