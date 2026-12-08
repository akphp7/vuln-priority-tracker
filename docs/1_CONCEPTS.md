# Concepts

| Term | Plain meaning |
|---|---|
| Vulnerability | A weakness that an attacker can use |
| CVE | The public ID of one known vulnerability |
| CVSS | Score from 0 to 10 for technical severity |
| EPSS | Estimated probability (0 to 1) of exploitation in the next 30 days |
| KEV | CISA's list of vulnerabilities known to be exploited |
| Asset | Something to protect: server, image, laptop |
| Exposed | Reachable by users or from the internet |
| Triage | Deciding what matters first |
| Remediation | Fixing, usually by patching or upgrading |
| Compensating control | A temporary protection when no fix exists, such as a firewall rule |
| SLA | Deadline for fixing, based on priority |
| Exception | Approved, time-limited acceptance of a risk |
| Scan coverage | Whether every asset was actually scanned |
| False positive | Reported, but not really a problem |

## Life cycle
Discover -> prioritize -> assign owner -> fix -> rescan -> close (or reopen if it returns).

## CVSS, EPSS and KEV differ
CVSS: how bad could it be? EPSS: how likely is it? KEV: is it already happening?

This project uses the scanner's severity label, not the numeric CVSS score.
