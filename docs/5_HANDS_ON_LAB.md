# Hands-on lab

Run these in order from the project folder. After each step, compare your result with the expected one. Commands are for Windows PowerShell; on macOS/Linux use `cp -r` and `echo` instead of `Copy-Item` and `Set-Content`.

## 1. Demo
```
python -m vulnwatch demo
```
Expect 8 findings in scan 1 and 6 in scan 2. `reports/report.md`: **8 open, 4 overdue, 1 fixed**.

## 2. Tests
```
python -m unittest discover -s tests
```
Expect `Ran 6 tests ... OK`.

## 3. Dashboard
```
pip install -r requirements.txt
streamlit run dashboard.py
```
Expect 8 open, 1 P1, 4 overdue. Filter Owner = `Data Team`: 3 open, 1 P1, 2 overdue.

## 4. Accept a risk
```
python -m vulnwatch accept worker CVE-2099-0002 --reason "no vendor fix" --approver lead --expires 2027-01-31
```
Refresh the dashboard: overdue 4 → 3, `accepted = 1` for demo-xml, open unchanged. Set "As of" to `2027/02/01`: the exception has expired and it is overdue again.

## 5. Failed scan
```
python -m vulnwatch demo
Copy-Item sample\scan2 test3 -Recurse
Set-Content test3\web-api.json "oops"
python -m vulnwatch scan test3 --date 2026-11-20
```
Expect `4 findings, 2 assets scanned, 1 failed`. `web-api` shows `failed`; open stays 8.

## 6. Verified fix
```
Set-Content test3\worker.json '{"ArtifactName":"worker"}'
python -m vulnwatch scan test3 --date 2026-11-25
python -m vulnwatch report --date 2026-11-25
```
Expect 5 open, 4 fixed. All `worker` findings are closed because `worker` was scanned successfully and reported nothing.

Delete the `test3` folder when you are done.
