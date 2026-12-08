"""Step 5: turn the database into a weekly report and a CSV."""
import csv
from collections import Counter
from pathlib import Path

from .store import latest_coverage, open_findings


def action(f):
    if f["fixed_version"]:
        return f"Upgrade {f['package']} to {f['fixed_version']}"
    return "No fix yet: reduce exposure or request an exception"


def write_report(db, as_of, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rows = open_findings(db, as_of)
    fixed = db.execute("SELECT COUNT(*) FROM findings WHERE fixed_on IS NOT NULL").fetchone()[0]
    lines = [f"# Vulnerability report, {as_of}", "",
             f"- Open: {len(rows)}",
             f"- Overdue: {sum(r['overdue'] for r in rows)}",
             f"- Risk accepted: {sum(r['accepted'] for r in rows)}",
             f"- Verified fixed: {fixed}", "",
             "## Scan coverage gaps", ""]
    gaps = [c for c in latest_coverage(db) if c["status"] != "ok"]
    lines += [f"- {c['asset']}: {c['status']}" for c in gaps] or ["- None"]
    lines += ["", "## Open by owner", "", "| Owner | Open | Overdue |", "|---|---|---|"]
    total = Counter(r["owner"] for r in rows)
    late = Counter(r["owner"] for r in rows if r["overdue"])
    lines += [f"| {o} | {n} | {late[o]} |" for o, n in sorted(total.items())]
    lines += ["", "## Work queue", "",
              "| Priority | Asset | CVE | Why | Action | Due |", "|---|---|---|---|---|---|"]
    for r in rows:
        flag = " (overdue)" if r["overdue"] else " (accepted)" if r["accepted"] else ""
        lines.append(f"| {r['priority']} | {r['asset']} | {r['cve']} | {r['reason']} | "
                     f"{action(r)} | {r['due_date']}{flag} |")
    (folder / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with open(folder / "open_findings.csv", "w", encoding="utf-8", newline="") as f:
        if rows:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
    return folder / "report.md"
