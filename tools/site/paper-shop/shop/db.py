import sqlite3


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def one(db, query, *values):
    """The first row. Values never become part of the query."""
    return db.execute(query, values).fetchone()
