"""Run with: streamlit run dashboard.py   (after: python -m vulnwatch demo)"""
from datetime import date
from pathlib import Path

import pandas as pd
import streamlit as st

from vulnwatch import store

DB = Path(__file__).parent / "vulnwatch.db"
st.set_page_config(page_title="VulnTracker", layout="wide")
st.title("VulnTracker dashboard")
if not DB.exists():
    st.warning("No database yet. Run: python -m vulnwatch demo")
    st.stop()

db = store.connect(DB)
as_of = st.date_input("As of (affects overdue and exceptions)", date.today()).isoformat()
data = pd.DataFrame(store.open_findings(db, as_of))
coverage = pd.DataFrame(store.latest_coverage(db))
db.close()

if data.empty:
    st.success("No open findings.")
else:
    owners = st.multiselect("Owner", sorted(data["owner"].unique()))
    if owners:
        data = data[data["owner"].isin(owners)]
    a, b, c = st.columns(3)
    a.metric("Open", len(data))
    b.metric("P1", int((data["priority"] == "P1").sum()))
    c.metric("Overdue", int(data["overdue"].sum()))
    st.subheader("Open findings by priority")
    st.bar_chart(data["priority"].value_counts().sort_index())
    st.subheader("Work queue")
    st.dataframe(data[["priority", "asset", "cve", "package", "severity", "epss",
                       "in_kev", "owner", "due_date", "overdue", "accepted"]], hide_index=True)
st.subheader("Scan coverage (latest scan)")
st.dataframe(coverage, hide_index=True)
