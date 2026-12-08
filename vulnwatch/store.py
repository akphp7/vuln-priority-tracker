"""Step 4: track each finding's life cycle in SQLite."""
import csv
import sqlite3
from datetime import date, timedelta

from .prioritize import SLA_DAYS, prioritize

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
  name TEXT PRIMARY KEY, owner TEXT NOT NULL, exposed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
  scan_date TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS coverage (
  scan_date TEXT, asset TEXT, status TEXT, PRIMARY KEY (scan_date, asset));
CREATE TABLE IF NOT EXISTS findings (
  asset TEXT, cve TEXT, package TEXT, installed TEXT, fixed_version TEXT,
  severity TEXT, title TEXT, in_kev INTEGER, epss REAL,
  priority TEXT, reason TEXT, owner TEXT,
  first_seen TEXT, due_date TEXT, fixed_on TEXT, reopened INTEGER DEFAULT 0,
  PRIMARY KEY (asset, cve, package));
CREATE TABLE IF NOT EXISTS exceptions (
  asset TEXT, cve TEXT, reason TEXT NOT NULL, approver TEXT NOT NULL,
  expires TEXT NOT NULL, PRIMARY KEY (asset, cve));
"""


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def load_inventory(db, path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            db.execute("INSERT OR REPLACE INTO assets VALUES (?,?,?)",
                       (row["name"], row["owner"], int(row["exposed"].strip().lower() == "yes")))
    db.commit()


def record_scan(db, scan_date, findings, scanned, failed, kev, epss):
    day = date.fromisoformat(scan_date)
    latest = db.execute("SELECT MAX(scan_date) FROM scans").fetchone()[0]
    if latest and scan_date <= latest:
        raise ValueError(f"scan date must be after the last scan ({latest})")
    assets = {r["name"]: r for r in db.execute("SELECT * FROM assets")}
    with db:  # all or nothing
        db.execute("INSERT INTO scans VALUES (?)", (scan_date,))
        for name in sorted(set(assets) | scanned | failed):
            if name in failed:
                status = "failed"
            elif name not in scanned:
                status = "not scanned"
            elif name not in assets:
                status = "not in inventory"
            else:
                status = "ok"
            db.execute("INSERT INTO coverage VALUES (?,?,?)", (scan_date, name, status))

        seen = set()
        for f in findings:
            key = (f["asset"], f["cve"], f["package"])
            seen.add(key)
            asset = assets.get(f["asset"])
            owner = asset["owner"] if asset else "Unassigned"
            # an unknown asset is treated as exposed until someone confirms otherwise
            exposed = bool(asset["exposed"]) if asset else True
            score = epss.get(f["cve"], 0.0)
            priority, reason = prioritize(f["severity"], f["cve"] in kev, score, exposed)
            old = db.execute("SELECT * FROM findings WHERE asset=? AND cve=? AND package=?",
                             key).fetchone()
            if old is None or old["fixed_on"]:
                first_seen, reopened = scan_date, 0 if old is None else old["reopened"] + 1
            else:
                first_seen, reopened = old["first_seen"], old["reopened"]
            start = date.fromisoformat(first_seen)
            due = (start + timedelta(days=SLA_DAYS[priority])).isoformat()
            db.execute(
                "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*key, f["installed"], f["fixed_version"], f["severity"], f["title"],
                 int(f["cve"] in kev), score, priority, reason, owner,
                 first_seen, due, None, reopened))

        # Verify fixes: only an asset that was scanned successfully can close findings.
        for row in db.execute("SELECT asset, cve, package FROM findings WHERE fixed_on IS NULL").fetchall():
            if row["asset"] in scanned and tuple(row) not in seen:
                db.execute("UPDATE findings SET fixed_on=? WHERE asset=? AND cve=? AND package=?",
                           (day.isoformat(), *row))


def accept_risk(db, asset, cve, reason, approver, expires):
    date.fromisoformat(expires)
    if not db.execute("SELECT 1 FROM findings WHERE asset=? AND cve=?", (asset, cve)).fetchone():
        raise ValueError("no such finding")
    with db:
        db.execute("INSERT OR REPLACE INTO exceptions VALUES (?,?,?,?,?)",
                   (asset, cve, reason, approver, expires))


def open_findings(db, as_of):
    """Open findings, most urgent first, with overdue and exception flags."""
    return [dict(r) for r in db.execute("""
        SELECT f.*, e.expires IS NOT NULL AS accepted,
               (f.due_date < :d AND e.expires IS NULL) AS overdue
        FROM findings f
        LEFT JOIN exceptions e
          ON e.asset = f.asset AND e.cve = f.cve AND e.expires >= :d
        WHERE f.fixed_on IS NULL
        ORDER BY f.priority, f.in_kev DESC, f.epss DESC, f.asset""", {"d": as_of})]


def latest_coverage(db):
    return [dict(r) for r in db.execute("""
        SELECT asset, status FROM coverage
        WHERE scan_date = (SELECT MAX(scan_date) FROM scans) ORDER BY asset""")]
