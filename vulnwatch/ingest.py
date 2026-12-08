"""Step 1: read Trivy JSON reports. One file per asset; the file name is the asset name."""
import json
from pathlib import Path


def read_scan(folder):
    """Return (findings, scanned_assets, failed_assets) for one folder of reports."""
    findings, scanned, failed = {}, set(), set()
    for path in sorted(Path(folder).glob("*.json")):
        asset = path.stem
        try:
            report = json.loads(path.read_text(encoding="utf-8-sig"))
            if "ArtifactName" not in report:
                raise ValueError("not a Trivy report")
            for result in report.get("Results") or []:
                for v in result.get("Vulnerabilities") or []:
                    item = {
                        "asset": asset,
                        "cve": v["VulnerabilityID"],
                        "package": v.get("PkgName", ""),
                        "installed": v.get("InstalledVersion", ""),
                        "fixed_version": v.get("FixedVersion", ""),
                        "severity": v.get("Severity", "UNKNOWN").upper(),
                        "title": v.get("Title", ""),
                    }
                    findings[(asset, item["cve"], item["package"])] = item
            scanned.add(asset)
        except (ValueError, KeyError, AttributeError, TypeError):
            failed.add(asset)
            # drop anything half-read from a broken report
            findings = {k: f for k, f in findings.items() if k[0] != asset}
    return list(findings.values()), scanned, failed
