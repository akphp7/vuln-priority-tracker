"""Step 2: threat intelligence. KEV = exploited already. EPSS = chance of exploitation."""
import csv
import json
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="


def _get_json(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def load_offline(folder):
    with open(f"{folder}/kev.json", encoding="utf-8") as f:
        kev = {v["cveID"] for v in json.load(f)["vulnerabilities"]}
    with open(f"{folder}/epss.csv", encoding="utf-8", newline="") as f:
        epss = {row["cve"]: float(row["epss"]) for row in csv.DictReader(f)}
    return kev, epss


def load_live(cves):
    kev = {v["cveID"] for v in _get_json(KEV_URL)["vulnerabilities"]}
    wanted = sorted(c for c in set(cves) if c.startswith("CVE-"))
    epss = {}
    for i in range(0, len(wanted), 80):  # small batches keep the URL short
        for row in _get_json(EPSS_URL + ",".join(wanted[i:i + 80]))["data"]:
            epss[row["cve"]] = float(row["epss"])
    return kev, epss
