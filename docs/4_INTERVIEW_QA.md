# Interview questions

**Explain the project in 30 seconds.**
It takes container scan reports, adds KEV and EPSS data, ranks findings by risk, assigns owners and deadlines, and confirms fixes by rescanning.

**Why not sort by CVSS?**
Severity says how bad it could be, not whether anyone is exploiting it. KEV and EPSS add that, and exposure adds local context.

**9.8 on an isolated test box, or 7.5 in KEV on a public server?**
Usually the KEV one on the public server. I would first confirm the version and the exposure.

**How do you know a fix worked?**
The finding is absent from a successful rescan of that asset.

**What if the scan fails?**
Nothing is closed for that asset, and it appears as a coverage gap.

**No patch exists. What now?**
Compensating control plus a time-limited, approved exception.

**Why SQLite?**
One file, no server, enough for one user. A team tool would use a server database.

**Weakness of your tool?**
Pick one from the README limitations and say how you would fix it.

**How would you use AI here?**
To draft remediation notes for an analyst to check, never to close findings or approve exceptions. (This is not implemented.)

**What did you build yourself?**
Answer truthfully: mention the reference project, the AI help you had, and the changes you made.
