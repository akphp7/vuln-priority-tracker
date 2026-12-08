"""Step 3: decide what to fix first. Rules are checked top to bottom."""

SLA_DAYS = {"P1": 15, "P2": 30, "P3": 90, "P4": 180}


def prioritize(severity, in_kev, epss, exposed):
    """Return (priority, reason)."""
    if in_kev:
        return "P1", "Known exploited (CISA KEV)"
    if exposed and (epss >= 0.5 or severity == "CRITICAL"):
        return "P1", "Exposed asset with critical severity or very high EPSS"
    if epss >= 0.1 or severity == "CRITICAL":
        return "P2", "High EPSS or critical severity"
    if exposed and severity == "HIGH":
        return "P2", "High severity on an exposed asset"
    if severity in ("HIGH", "MEDIUM"):
        return "P3", "Moderate risk"
    return "P4", "Low risk"
