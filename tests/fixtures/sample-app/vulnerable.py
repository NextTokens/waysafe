import os
import sqlite3
from flask import request


def command_route():
    command = request.args.get("command")
    os.system(command)


def query_route():
    username = request.form.get("username")
    connection = sqlite3.connect(":memory:")
    connection.execute("SELECT * FROM users WHERE name = '" + username + "'")


def safe_constant():
    os.system("git status --short")
