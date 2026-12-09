# VulnTracker

**Risk-based vulnerability prioritization and remediation tracking.**

VulnTracker reads container scan reports, ranks every finding by real-world risk, assigns owners and deadlines, and closes a finding only when a later, successful scan proves it is gone. It also reports assets that were never scanned, so blind spots are visible.

`Python 3.9+` · `SQLite` · `Streamlit` · `Trivy JSON` · `CISA KEV` · `FIRST EPSS`

![Dashboard overview](docs/images/dashboard-overview.png)

---

## Table of contents

1. [The problem](#1-the-problem)
2. [What VulnTracker does](#2-what-vulntracker-does)
3. [How it works](#3-how-it-works)
4. [Quick start](#4-quick-start)
5. [Priority rules](#5-priority-rules)
6. [Walkthrough with the sample data](#6-walkthrough-with-the-sample-data)
7. [Using your own scans](#7-using-your-own-scans)
8. [Command reference](#8-command-reference)
9. [Project structure](#9-project-structure)
10. [Data model](#10-data-model)
11. [Design decisions](#11-design-decisions)
12. [Testing](#12-testing)
13. [Limitations](#13-limitations)
14. [Roadmap](#14-roadmap)
15. [Further documentation](#15-further-documentation)
16. [Credits and licence](#16-credits-and-licence)

---

## 1. The problem

A vulnerability scanner can report thousands of findings. A security team cannot fix them all at once, and sorting by severity score alone buries the few that matter. A good program has to answer four questions:

| Question | How VulnTracker answers it |
|---|---|
| What should we fix first? | Priority tiers P1–P4 from exploitation evidence, severity and exposure |
| Who owns it, and by when? | Owner from the asset inventory, SLA due date per priority |
| Was it really fixed? | A successful rescan of that asset no longer reports it |
| Are we scanning everything? | Coverage status for every asset on every scan |

## 2. What VulnTracker does

- Reads one Trivy JSON report per asset.
- Enriches each CVE with **CISA KEV** (confirmed exploited) and **EPSS** (probability of exploitation in 30 days).
- Assigns a priority (P1–P4) with a human-readable reason.
- Stores findings in SQLite with first-seen date, due date, owner, and fixed date.
- Reopens a finding if it comes back after being fixed.
- Records time-limited **risk exceptions** with a reason and an approver.
- Flags coverage gaps: `failed`, `not scanned`, `not in inventory`.
- Produces a Markdown report, a CSV, and an interactive Streamlit dashboard.

## 3. How it works

```mermaid
flowchart LR
    A[Trivy JSON reports<br/>one file per asset] --> B[ingest.py<br/>parse and validate]
    C[assets.csv<br/>owner, exposed] --> E
    D[CISA KEV and EPSS] --> F[enrich.py]
    B --> E[prioritize.py<br/>P1 to P4 and reason]
    F --> E
    E --> G[(SQLite<br/>store.py)]
    G --> H[report.py<br/>report.md and CSV]
    G --> I[dashboard.py<br/>Streamlit]
```

One scan, in order:

1. **Ingest.** Each `*.json` file is one asset. A file that is not valid Trivy output counts as a *failed* scan, which is different from a clean one.
2. **Enrich.** Look up each CVE in KEV and EPSS. A CVE with no EPSS entry is treated as 0.
3. **Prioritize.** Apply the rules in [section 5](#5-priority-rules).
4. **Track.** Insert new findings, keep the original first-seen date of existing ones, and compute the due date from the priority.
5. **Verify fixes.** An open finding is closed only if its asset was scanned successfully **and** the finding is absent.
6. **Report.** Write the Markdown report and CSV, and serve the dashboard.

## 4. Quick start

Requirements: Python 3.9 or newer. The command line tool uses only the standard library; the dashboard needs `streamlit` and `pandas`.

```bash
git clone https://github.com/akphp7/vuln-priority-tracker.git
cd vuln-priority-tracker

python -m vulnwatch demo                 # build the sample database and report
python -m unittest discover -s tests     # run the 6 tests

python -m venv .venv                     # optional but recommended
# Windows: .\.venv\Scripts\Activate.ps1      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run dashboard.py
```

Expected demo output:

```
2026-10-01: 8 findings, 3 assets scanned, 0 failed
2026-11-15: 6 findings, 3 assets scanned, 0 failed
```

> The Python package is named `vulnwatch`, so commands use `python -m vulnwatch`. The project name is VulnTracker.

## 5. Priority rules

Rules are checked from top to bottom; the first match wins.

| Priority | Condition | Fix within |
|---|---|---|
| **P1** | In CISA KEV, **or** asset is exposed and (severity is critical or EPSS ≥ 0.5) | 15 days |
| **P2** | EPSS ≥ 0.1 or severity is critical, **or** asset is exposed and severity is high | 30 days |
| **P3** | Severity is high or medium | 90 days |
| **P4** | Everything else | 180 days |

The thresholds and deadlines are choices made for this project, not an industry standard. They live in `vulnwatch/prioritize.py` and are easy to change.

**Why not just sort by CVSS?** Severity says how bad a flaw *could* be. KEV says it is *already being exploited*. EPSS says how *likely* exploitation is. Exposure says whether an attacker can reach it. A high-severity flaw that is being exploited belongs ahead of a critical one that is not.

## 6. Walkthrough with the sample data

The sample data in `sample/` has two scans of three assets (dates 2026-10-01 and 2026-11-15). After `python -m vulnwatch demo`, `reports/report.md` shows **8 open, 4 overdue, 1 verified fixed**.

![Work queue](docs/images/dashboard-work-queue.png)

What to notice:

| Observation | Explanation |
|---|---|
| `libc6` (HIGH) is **P1**, but `demo-xml` (CRITICAL) is only **P2** | libc6 is in KEV; demo-xml has EPSS 0.03 and sits on an internal asset |
| 8 open although the rescan found 6 | `billing` was **not rescanned**, so its 2 findings stay open |
| `test-box` has owner `Unassigned` | It is not in the inventory; it is treated as exposed until someone confirms otherwise |
| Log4Shell on `web-api` is gone | `web-api` was scanned successfully and the CVE was absent, so it is marked fixed |

Try these experiments (full steps in [docs/5_HANDS_ON_LAB.md](docs/5_HANDS_ON_LAB.md)):

- **Accept a risk** and watch overdue drop from 4 to 3.
- **Break a report** (`Set-Content test3\web-api.json "oops"`) and see `web-api` become `failed` with nothing closed.
- **Fake a clean rescan** of `worker` and watch its findings close.

## 7. Using your own scans

1. Install [Trivy](https://trivy.dev) and save one JSON report per asset. **The file name is the asset name.**

   ```bash
   trivy image --format json --output scans/web-api.json python:3.9-slim
   ```

2. Create an inventory CSV with the columns `name,owner,exposed` (`exposed` is `yes` or `no`):

   ```csv
   name,owner,exposed
   web-api,App Team,yes
   worker,Data Team,no
   ```

3. Record the scan using a separate database so demo and real data do not mix:

   ```bash
   python -m vulnwatch --db real.db scan scans --inventory my_assets.csv --live
   python -m vulnwatch --db real.db report
   ```

`--live` downloads the real KEV catalogue and queries the EPSS API. Without it, the small files in `sample/feeds/` are used.

> **Status:** the live download and a real Trivy scan have not yet been tested by the author. The tested path uses the included sample reports.

## 8. Command reference

| Command | Purpose |
|---|---|
| `python -m vulnwatch demo` | Rebuild the sample database and report |
| `python -m vulnwatch scan FOLDER [--date YYYY-MM-DD] [--inventory FILE] [--live]` | Record one scan. Dates must increase |
| `python -m vulnwatch accept ASSET CVE --reason R --approver A --expires YYYY-MM-DD` | Record a time-limited risk exception |
| `python -m vulnwatch report [--date YYYY-MM-DD]` | Write `reports/report.md` and `reports/open_findings.csv` |
| `--db FILE` (before the command) | Use a different database file |

## 9. Project structure

```
vuln-priority-tracker/
├── vulnwatch/          application package
│   ├── ingest.py       read Trivy JSON, detect broken reports
│   ├── enrich.py       load KEV and EPSS (offline or live)
│   ├── prioritize.py   priority rules and SLA days
│   ├── store.py        SQLite schema, life cycle, coverage, exceptions
│   ├── report.py       Markdown report and CSV
│   └── __main__.py     command line
├── dashboard.py        Streamlit dashboard
├── sample/             demo scans, inventory, KEV/EPSS snapshots (synthetic)
├── tests/              unit tests
├── reports/            generated report and CSV
├── docs/               detailed documentation
└── requirements.txt
```

## 10. Data model

| Table | Purpose | Key columns |
|---|---|---|
| `assets` | Inventory | `name`, `owner`, `exposed` |
| `scans` | One row per recorded scan | `scan_date` |
| `coverage` | Status of every asset per scan | `scan_date`, `asset`, `status` |
| `findings` | The life cycle of each finding | `asset`, `cve`, `package`, `priority`, `first_seen`, `due_date`, `fixed_on`, `reopened` |
| `exceptions` | Accepted risks | `asset`, `cve`, `reason`, `approver`, `expires` |

A finding is identified by **asset + CVE + package**.

## 11. Design decisions

| Decision | Reason |
|---|---|
| A failed scan closes nothing | No evidence of a vulnerability is not evidence of a fix |
| Due date is based on first-seen, not on the latest scan | Rescanning must not reset the deadline |
| Exceptions expire | Accepted risk should be revisited, and an expired exception makes the finding overdue again |
| Unknown assets are treated as exposed | Safer default until an owner confirms |
| Scan recording is one transaction | A scan is saved completely or not at all |
| SQLite and standard library | One file, no server, easy to run and review |

## 12. Testing

```bash
python -m unittest discover -s tests
```

The 6 tests cover: priority rules; close and reopen on rescan; failed or missing scans closing nothing; overdue and exception expiry; rejection of out-of-order scan dates; and handling of a broken report.

## 13. Limitations

- Sample data is synthetic: `CVE-2099-*` entries are invented, and sample EPSS values are illustrative.
- Reads Trivy vulnerability results only (no Nessus, port scans, or misconfiguration findings).
- The dashboard shows the latest state, not history. Its date picker changes only the overdue and exception flags.
- Priority and due date are recalculated at every scan from the latest data.
- An exception applies to a CVE on one asset, across all its packages.
- No authentication, ticketing, cloud, or Kubernetes integration.
- A valid but incomplete report (for example, a scanner configured to skip packages) would look like a fix.

## 14. Roadmap

- Numeric CVSS and per-priority trend charts
- Owner filter for the coverage table
- Mean time to remediate metric
- Ticket creation for P1 findings
- Import from other scanners

## 15. Further documentation

| Document | For |
|---|---|
| [docs/1_CONCEPTS.md](docs/1_CONCEPTS.md) | Vulnerability management terms in plain language |
| [docs/2_CODE_WALKTHROUGH.md](docs/2_CODE_WALKTHROUGH.md) | Reading the code, file by file |
| [docs/3_RUNBOOK.md](docs/3_RUNBOOK.md) | How a team would use the output each cycle |
| [docs/4_INTERVIEW_QA.md](docs/4_INTERVIEW_QA.md) | Questions and answers about the project |
| [docs/5_HANDS_ON_LAB.md](docs/5_HANDS_ON_LAB.md) | Step-by-step experiments with expected results |

## 16. Credits and licence

Design ideas were studied from [evwalt/vuln-triage-lab](https://github.com/evwalt/vuln-triage-lab). The code here is written separately and is much smaller. Built with AI assistance.

Released under the [MIT Licence](LICENSE).
