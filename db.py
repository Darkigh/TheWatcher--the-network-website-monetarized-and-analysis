import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
DB_FILE = HERE / "thewatcher.db"


def now():
    return datetime.now().isoformat(timespec="seconds")


def _connect():
    c = sqlite3.connect(DB_FILE)
    c.row_factory = sqlite3.Row
    return c


def init():
    with closing(_connect()) as c:
        c.executescript((HERE / "schema.sql").read_text())
        c.commit()


def query(sql, args=()):
    with closing(_connect()) as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def execute(sql, args=()):
    with closing(_connect()) as c:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid
