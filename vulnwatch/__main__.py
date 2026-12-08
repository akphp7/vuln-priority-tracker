"""Command line: python -m vulnwatch demo | scan | accept | report"""
import argparse
from datetime import date
from pathlib import Path

from . import enrich, ingest, report, store

ROOT = Path(__file__).resolve().parent.parent


def run_scan(db, folder, scan_date, live):
    findings, scanned, failed = ingest.read_scan(folder)
    if not scanned and not failed:
        raise SystemExit(f"no .json reports in {folder}")
    if live:
        kev, epss = enrich.load_live(f["cve"] for f in findings)
    else:
        kev, epss = enrich.load_offline(ROOT / "sample" / "feeds")
    store.record_scan(db, scan_date, findings, scanned, failed, kev, epss)
    print(f"{scan_date}: {len(findings)} findings, {len(scanned)} assets scanned, {len(failed)} failed")


def main():
    parser = argparse.ArgumentParser(prog="vulnwatch")
    parser.add_argument("--db", default=str(ROOT / "vulnwatch.db"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="rebuild the sample database and report")
    scan = sub.add_parser("scan", help="record a folder of Trivy reports")
    scan.add_argument("folder")
    scan.add_argument("--date", default=date.today().isoformat())
    scan.add_argument("--inventory", default=str(ROOT / "sample" / "assets.csv"))
    scan.add_argument("--live", action="store_true", help="download real KEV and EPSS data")
    accept = sub.add_parser("accept", help="record a time-limited risk exception")
    for name in ("asset", "cve", "--reason", "--approver", "--expires"):
        accept.add_argument(name, **({"required": True} if name.startswith("--") else {}))
    rep = sub.add_parser("report")
    rep.add_argument("--date", default=date.today().isoformat())
    args = parser.parse_args()

    if args.command == "demo":
        Path(args.db).unlink(missing_ok=True)
    db = store.connect(args.db)
    try:
        if args.command == "demo":
            store.load_inventory(db, ROOT / "sample" / "assets.csv")
            run_scan(db, ROOT / "sample" / "scan1", "2026-10-01", False)
            run_scan(db, ROOT / "sample" / "scan2", "2026-11-15", False)
            print(report.write_report(db, "2026-11-15", ROOT / "reports"))
        elif args.command == "scan":
            store.load_inventory(db, args.inventory)
            run_scan(db, args.folder, args.date, args.live)
        elif args.command == "accept":
            store.accept_risk(db, args.asset, args.cve, args.reason, args.approver, args.expires)
            print("exception recorded")
        else:
            print(report.write_report(db, args.date, ROOT / "reports"))
    finally:
        db.close()


if __name__ == "__main__":
    main()
