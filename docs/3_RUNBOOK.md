# Remediation runbook

## Each scan cycle
1. Scan every asset in the inventory.
2. Record the scan, then open the report.
3. Fix coverage gaps first: `failed`, `not scanned`, `not in inventory`.
4. Work the queue from P1 down.
5. For each item, tell the owner: CVE, asset, why it matters, action, due date.
6. After the fix, rescan. Close only on scan evidence.

## Overdue item
Ask the owner what is blocking it, agree a new plan, and escalate P1 to the lead. The due date is not edited.

## No fix available
Reduce exposure (restrict network access, disable the feature), then request an exception with a reason, approver and expiry date.

## Suspected false positive
Check the installed version against the vendor advisory and record the evidence. Do not delete the finding.

## Message template
> [P1] CVE-ID on ASSET. Known to be exploited: yes/no. Action: upgrade PACKAGE to VERSION. Due: DATE. Please confirm an owner and planned date.
