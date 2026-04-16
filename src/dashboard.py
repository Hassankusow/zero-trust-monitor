"""
Zero Trust Network Monitor — Streamlit Dashboard

Interactive security dashboard mirroring what Zscaler ZIA/ZPA
surfaces in enterprise environments: access decisions, risk scores,
policy violations, and threat actor detection.
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import sqlite3
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

st.set_page_config(
    page_title="Zero Trust Network Monitor",
    page_icon="🔐",
    layout="wide",
)

DB_PATH = Path(__file__).parent.parent / "zero_trust.db"


@st.cache_data
def load_db():
    """Auto-generate data if DB doesn't exist."""
    if not DB_PATH.exists():
        from generate_traffic import generate_logs, store_logs
        from policy_engine import user_risk_summary
        logs = generate_logs(2000)
        store_logs(logs, str(DB_PATH))
    conn = sqlite3.connect(str(DB_PATH))
    df = pd.read_sql("SELECT * FROM access_logs", conn)
    conn.close()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


df = load_db()

# ─── Header ──────────────────────────────────────────────────────────────────

st.title("🔐 Zero Trust Network Monitor")
st.markdown("Enterprise access control dashboard — policy enforcement, anomaly detection, and risk scoring.")
st.divider()

# ─── KPI Cards ───────────────────────────────────────────────────────────────

total     = len(df)
blocked   = len(df[df["action"] == "BLOCK"])
challenged= len(df[df["action"] == "CHALLENGE"])
anomalies = df["is_anomaly"].sum()
avg_risk  = round(df["risk_score"].mean(), 1)
high_risk = len(df[df["risk_score"] >= 70])

c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Events",     f"{total:,}")
c2.metric("Blocked",          f"{blocked:,}",    delta=f"{blocked/total*100:.1f}%", delta_color="inverse")
c3.metric("Challenged (MFA)", f"{challenged:,}")
c4.metric("Anomalies",        f"{int(anomalies):,}", delta_color="inverse")
c5.metric("Avg Risk Score",   f"{avg_risk}/100")
c6.metric("High Risk Events", f"{high_risk:,}",  delta_color="inverse")

st.divider()

# ─── Filters ─────────────────────────────────────────────────────────────────

col_f1, col_f2, col_f3 = st.columns(3)
with col_f1:
    dept_filter = st.multiselect("Department", options=sorted(df["department"].unique()), default=[])
with col_f2:
    action_filter = st.multiselect("Action", options=["ALLOW", "CHALLENGE", "BLOCK"], default=[])
with col_f3:
    risk_min = st.slider("Min Risk Score", 0, 100, 0)

filtered = df.copy()
if dept_filter:   filtered = filtered[filtered["department"].isin(dept_filter)]
if action_filter: filtered = filtered[filtered["action"].isin(action_filter)]
filtered = filtered[filtered["risk_score"] >= risk_min]

# ─── Access Decisions Chart ───────────────────────────────────────────────────

st.subheader("📊 Access Decisions by Department")
dept_action = filtered.groupby(["department", "action"]).size().reset_index(name="count")
fig = px.bar(dept_action, x="department", y="count", color="action",
             color_discrete_map={"ALLOW": "#2ecc71", "CHALLENGE": "#f39c12", "BLOCK": "#e74c3c"},
             barmode="group")
fig.update_layout(height=350, margin=dict(t=20, b=20))
st.plotly_chart(fig, use_container_width=True)

# ─── Risk Score Distribution + Hourly Access ─────────────────────────────────

col_left, col_right = st.columns(2)

with col_left:
    st.subheader("🎯 Risk Score Distribution")
    fig2 = px.histogram(filtered, x="risk_score", nbins=20,
                        color_discrete_sequence=["#3498db"])
    fig2.add_vline(x=40, line_dash="dash", line_color="orange", annotation_text="Challenge threshold")
    fig2.add_vline(x=80, line_dash="dash", line_color="red",    annotation_text="Block threshold")
    fig2.update_layout(height=300, margin=dict(t=20, b=20))
    st.plotly_chart(fig2, use_container_width=True)

with col_right:
    st.subheader("🕐 Access Volume by Hour")
    hourly = filtered.groupby("hour").agg(
        total=("event_id", "count"),
        blocked=("action", lambda x: (x == "BLOCK").sum())
    ).reset_index()
    fig3 = go.Figure()
    fig3.add_trace(go.Bar(x=hourly["hour"], y=hourly["total"],  name="Total",   marker_color="#3498db"))
    fig3.add_trace(go.Bar(x=hourly["hour"], y=hourly["blocked"], name="Blocked", marker_color="#e74c3c"))
    fig3.add_vrect(x0=0, x1=7.5,  fillcolor="gray", opacity=0.1, line_width=0, annotation_text="Off-hours")
    fig3.add_vrect(x0=17.5, x1=23, fillcolor="gray", opacity=0.1, line_width=0)
    fig3.update_layout(height=300, margin=dict(t=20, b=20), barmode="overlay")
    st.plotly_chart(fig3, use_container_width=True)

# ─── User Risk Table ──────────────────────────────────────────────────────────

st.subheader("👤 User Risk Scores")
user_risk = filtered.groupby(["user_name", "department", "role"]).agg(
    total_events=("event_id", "count"),
    blocked=("action", lambda x: (x == "BLOCK").sum()),
    avg_risk=("risk_score", "mean"),
    max_risk=("risk_score", "max"),
    off_hours=("off_hours", "sum"),
    unmanaged=("device_managed", lambda x: (x == 0).sum()),
    untrusted_loc=("location_trusted", lambda x: (x == 0).sum()),
).reset_index()
user_risk["avg_risk"] = user_risk["avg_risk"].round(1)

def color_risk(val):
    if val >= 70: return "background-color: #ffd5d5"
    if val >= 40: return "background-color: #fff3cd"
    return ""

st.dataframe(
    user_risk.sort_values("avg_risk", ascending=False).style.map(color_risk, subset=["avg_risk", "max_risk"]),
    use_container_width=True,
    height=300,
)

# ─── High Risk App Access ─────────────────────────────────────────────────────

st.subheader("🚨 High Risk Application Access Attempts")
high_risk_apps = filtered[filtered["app_risk_level"].isin(["high", "critical"])][
    ["timestamp", "user_name", "department", "app_name", "app_risk_level", "action", "risk_score", "location_city"]
].sort_values("risk_score", ascending=False)

st.dataframe(high_risk_apps.head(20), use_container_width=True, height=280)

# ─── Untrusted Locations ──────────────────────────────────────────────────────

st.subheader("🌍 Access from Untrusted Locations")
untrusted = filtered[filtered["location_trusted"] == 0]
if not untrusted.empty:
    loc_counts = untrusted.groupby(["location_city", "location_country"]).agg(
        attempts=("event_id", "count"),
        blocked=("action", lambda x: (x == "BLOCK").sum()),
        avg_risk=("risk_score", "mean")
    ).reset_index().sort_values("attempts", ascending=False)
    loc_counts["avg_risk"] = loc_counts["avg_risk"].round(1)
    st.dataframe(loc_counts, use_container_width=True)
else:
    st.success("No access attempts from untrusted locations in current filter.")

# ─── Raw Event Log ────────────────────────────────────────────────────────────

with st.expander("📋 Raw Access Event Log"):
    st.dataframe(
        filtered[["timestamp","user_name","department","app_name","app_risk_level",
                  "action","risk_score","location_city","device_type","off_hours"]]
        .sort_values("timestamp", ascending=False)
        .head(200),
        use_container_width=True,
    )
