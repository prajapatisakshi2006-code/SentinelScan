"""SQLite scan history."""
import json, os, sqlite3
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

def db_path(): return Path(os.environ.get("SENTINEL_DB_PATH", "sentinel.db"))
def connect():
    c = sqlite3.connect(db_path()); c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, target TEXT NOT NULL, scanned_at TEXT NOT NULL, score INTEGER NOT NULL, source TEXT NOT NULL, payload TEXT NOT NULL)")
    return c

def save(result, source="live"):
    with closing(connect()) as c:
        cur = c.execute("INSERT INTO scans(target,scanned_at,score,source,payload) VALUES(?,?,?,?,?)", (result["target"], result["scanned_at"], result["score"], source, json.dumps(result)))
        c.commit()
        return cur.lastrowid

def history(limit=100):
    with closing(connect()) as c: return [dict(r) for r in c.execute("SELECT id,target,scanned_at,score,source,payload FROM scans ORDER BY id DESC LIMIT ?", (limit,))]

def get(scan_id):
    with closing(connect()) as c:
        row=c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

def seed_demo():
    if history(1): return
    samples = [("docs.example.org",89,[]),("shop.example.net",68,[]),("api.example.com",94,[])]
    for host, score, findings in samples:
        dt=datetime.now(timezone.utc).isoformat()
        save({"target":host,"scanned_at":dt,"score":score,"grade":"A" if score>=90 else "B" if score>=75 else "C","findings":findings,"checks":{"demo":True}}, "demo")
