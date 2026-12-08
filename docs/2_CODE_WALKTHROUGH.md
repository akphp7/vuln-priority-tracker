# Code walkthrough

Read in this order, running `python -m vulnwatch demo` first.

## 1. sample/
`scan1` is the first scan, `scan2` the rescan. `assets.csv` gives owner and exposure.

## 2. ingest.py: `read_scan`
Returns findings, scanned assets and failed assets. A finding is unique by (asset, CVE, package). A broken file counts as failed, which is different from clean.

## 3. enrich.py
`load_offline` reads sample files. `load_live` downloads KEV and asks the EPSS API in batches of 80. A CVE with no EPSS entry gets 0.

## 4. prioritize.py: `prioritize`
Plain `if` statements from most to least urgent. Know this by heart.

## 5. store.py
Tables: `assets`, `scans`, `coverage`, `findings`, `exceptions`.

`record_scan`:
1. Rejects a scan dated on or before the last one.
2. Writes coverage status for every asset.
3. Inserts or updates findings. `first_seen` is kept, so the deadline does not reset at every scan.
4. A finding that returns after being fixed is reopened with a new deadline.
5. Closes a missing finding only if its asset was scanned successfully.

`with db:` makes this one transaction: all of it is saved, or none.

`open_findings` uses a LEFT JOIN so findings without an exception are kept. An expired exception does not match, so the finding can be overdue again.

## 6. report.py and dashboard.py
Both read the same query, so their numbers come from one place.

## 7. __main__.py
`argparse` turns commands into function calls.

## Practice changes
1. Add numeric CVSS from Trivy to the table.
2. Add a "mean days to fix" metric.
3. Let the dashboard filter by priority.
4. Write a test for an asset that is not in the inventory.
