# VulnWatch

A small vulnerability management tool: it reads container scan results, ranks what to fix first, tracks each finding until a rescan confirms the fix, and reports scan coverage gaps.

## Why
A scanner produces a long list. A team needs to know what to fix first, who owns it, when it is due, and whether the fix really worked.

## How it works
```
Trivy JSON -> ingest -> enrich (KEV, EPSS) -> prioritize -> SQLite -> report / CSV / dashboard
assets.csv (owner, exposed) ------------------------------^
```

## Quick start (Windows PowerShell)
Needs Python 3.9 or newer. The command line tool needs no extra packages.
```
python -m vulnwatch demo
python -m unittest discover -s tests
pip install -r requirements.txt
streamlit run dashboard.py
```

## Priority rules (first match wins)
| Priority | Rule | Fix within |
|---|---|---|
| P1 | In CISA KEV; or exposed and (critical or EPSS >= 0.5) | 15 days |
| P2 | EPSS >= 0.1 or critical; or exposed and high | 30 days |
| P3 | High or medium | 90 days |
| P4 | Everything else | 180 days |

The thresholds and deadlines are choices made for this project, not an industry standard.

## Demo result (as of 2026-11-15)
8 open findings, 4 overdue, 1 verified fixed. `billing` was not scanned, so its findings stay open. `test-box` is not in the inventory.

## Use your own scans
Install Trivy, then save one report per asset. The file name is the asset name.
```
trivy image --format json --output scans/web-api.json python:3.9-slim
python -m vulnwatch --db real.db scan scans --live --inventory sample/assets.csv
python -m vulnwatch --db real.db report
```
Edit the inventory first so that it lists your assets. `--live` downloads real KEV and EPSS data. Use a separate `--db` so demo and real data do not mix.

## Record a risk exception
```
python -m vulnwatch accept worker CVE-2099-0002 --reason "no vendor fix" --approver "Security lead" --expires 2027-01-31
```

## Files
| File | Job |
|---|---|
| `vulnwatch/ingest.py` | Read Trivy reports, detect broken ones |
| `vulnwatch/enrich.py` | Load KEV and EPSS |
| `vulnwatch/prioritize.py` | Priority rules and SLA days |
| `vulnwatch/store.py` | SQLite tables, life cycle, coverage, exceptions |
| `vulnwatch/report.py` | Markdown report and CSV |
| `vulnwatch/__main__.py` | Commands |
| `dashboard.py` | Streamlit dashboard |
| `tests/` | 6 unit tests |

## Limitations
- Sample data is synthetic. `CVE-2099-*` entries are invented, and sample EPSS values are illustrative.
- Reads Trivy vulnerability results only (no Nessus, port scans or misconfigurations).
- The dashboard shows the latest state, not history; the date picker changes only overdue and exception flags.
- Priority and deadline are recalculated at each scan from the latest data.
- An exception applies to a CVE on one asset, across its packages.
- No login, ticketing, cloud or Kubernetes integration.
- A report that is valid but incomplete (for example, a scanner configured to skip packages) would look like a fix.

## Reference
Design ideas were studied from https://github.com/evwalt/vuln-triage-lab. The code here is written separately and is much smaller.

Built with AI assistance.
