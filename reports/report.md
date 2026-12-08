# Vulnerability report, 2026-11-15

- Open: 8
- Overdue: 4
- Risk accepted: 0
- Verified fixed: 1

## Scan coverage gaps

- billing: not scanned
- test-box: not in inventory

## Open by owner

| Owner | Open | Overdue |
|---|---|---|
| App Team | 2 | 1 |
| Data Team | 3 | 2 |
| Finance IT | 2 | 1 |
| Unassigned | 1 | 0 |

## Work queue

| Priority | Asset | CVE | Why | Action | Due |
|---|---|---|---|---|---|
| P1 | worker | CVE-2023-4911 | Known exploited (CISA KEV) | Upgrade libc6 to 2.36-9+deb12u3 | 2026-10-16 (overdue) |
| P2 | billing | CVE-2099-0001 | High EPSS or critical severity | Upgrade demo-http to 1.1 | 2026-10-31 (overdue) |
| P2 | web-api | CVE-2099-0001 | High EPSS or critical severity | Upgrade demo-http to 1.1 | 2026-10-31 (overdue) |
| P2 | worker | CVE-2099-0002 | High EPSS or critical severity | No fix yet: reduce exposure or request an exception | 2026-10-31 (overdue) |
| P3 | billing | CVE-2099-0003 | Moderate risk | Upgrade demo-zip to 3.2 | 2026-12-30 |
| P3 | web-api | CVE-2099-0003 | Moderate risk | Upgrade demo-zip to 3.2 | 2026-12-30 |
| P4 | test-box | CVE-2099-0004 | Low risk | Upgrade demo-log to 1.0 | 2027-05-14 |
| P4 | worker | CVE-2099-0004 | Low risk | Upgrade demo-log to 1.0 | 2027-03-30 |
