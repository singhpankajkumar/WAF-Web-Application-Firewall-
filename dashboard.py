import streamlit as st
import pandas as pd
import numpy as np
import os
import json
import requests
import time
from datetime import datetime, timedelta
from collections import Counter, defaultdict
import plotly.graph_objects as go
import plotly.express as px

# ──────────────────────────────────────────────────────────────────────────────
# PAGE CONFIGURATION
# ──────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="WAF Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ──────────────────────────────────────────────────────────────────────────────
# CUSTOM CSS
# ──────────────────────────────────────────────────────────────────────────────
st.markdown("""
    <style>
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 20px;
        border-radius: 10px;
        text-align: center;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    }
    .threat-high { color: #ff4d4d; font-weight: bold; }
    .threat-medium { color: #ffd633; font-weight: bold; }
    .threat-low { color: #66ff66; font-weight: bold; }
    .status-online { color: #00d084; font-weight: bold; }
    .status-offline { color: #ff4d4d; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

# ──────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ──────────────────────────────────────────────────────────────────────────────
WAF_API_URL = os.getenv("WAF_API_URL", "http://localhost:8000")
LOG_FILE = os.getenv("WAF_LOG", "waf.log")

# ──────────────────────────────────────────────────────────────────────────────
# HELPER FUNCTIONS
# ──────────────────────────────────────────────────────────────────────────────
def find_log_file() -> str:
    """Dynamically locate log file."""
    env_path = os.environ.get("WAF_LOG")
    if env_path and os.path.exists(env_path):
        return env_path

    script_dir = os.path.dirname(os.path.abspath(__file__))
    local_path = os.path.join(script_dir, "waf.log")
    if os.path.exists(local_path):
        return local_path

    cwd_path = os.path.join(os.getcwd(), "waf.log")
    if os.path.exists(cwd_path):
        return cwd_path

    return local_path


LOG_FILE = find_log_file()


def fetch_waf_api(endpoint: str) -> dict:
    """Fetch data from WAF API."""
    try:
        response = requests.get(f"{WAF_API_URL}{endpoint}", timeout=5)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        st.error(f"⚠️ API Error: {e}")
    return {}


@st.cache_data(ttl=2)
def load_logs() -> pd.DataFrame:
    """Load and parse WAF logs in JSON format."""
    try:
        if not os.path.exists(LOG_FILE):
            return pd.DataFrame(columns=[
                "Time", "Event", "IP", "Score", "Rules", "Duration", "StatusCode"
            ])

        data = []
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    log_entry = json.loads(line.strip())
                    
                    data.append({
                        "Time": log_entry.get("timestamp", ""),
                        "Event": log_entry.get("type", "UNKNOWN"),
                        "IP": log_entry.get("ip", ""),
                        "Path": log_entry.get("path", "-"),
                        "Score": log_entry.get("score", 0),
                        "Rules": ",".join(log_entry.get("rules", [])),
                        "Duration": log_entry.get("duration_ms", 0),
                        "StatusCode": log_entry.get("status_code", 0)
                    })
                except (json.JSONDecodeError, KeyError):
                    continue

        if not data:
            return pd.DataFrame(columns=[
                "Time", "Event", "IP", "Score", "Rules", "Duration", "StatusCode"
            ])

        df = pd.DataFrame(data)
        
        # Convert Time to datetime
        df["Time"] = pd.to_datetime(df["Time"], errors="coerce")
        
        return df

    except Exception as e:
        st.error(f" Error loading logs: {e}")
        return pd.DataFrame(columns=[
            "Time", "Event", "IP", "Score", "Rules", "Duration", "StatusCode"
        ])


def severity_color(score: int) -> str:
    """Determine threat severity color."""
    if score >= 10:
        return "🔴"
    elif score >= 5:
        return "🟡"
    return "🟢"


def severity_label(score: int) -> str:
    """Get severity label."""
    if score >= 10:
        return "High"
    elif score >= 5:
        return "Medium"
    return "Low"


# ──────────────────────────────────────────────────────────────────────────────
# TITLE & HEADER
# ──────────────────────────────────────────────────────────────────────────────
st.title(" Web Application Firewall Dashboard")
st.markdown("**Real-Time Threat Monitoring & Security Analytics**")

# Sidebar
with st.sidebar:
    st.markdown("###  Configuration")
    st.code(f"API: {WAF_API_URL}\nLog: {LOG_FILE}", language="")
    
    st.markdown("---")
    st.markdown("### Dashboard Options")
    
    time_range = st.selectbox(
        "Time Range",
        ["Last Hour", "Last 24 Hours", "Last 7 Days", "All Time"]
    )
    
    show_ml_metrics = st.checkbox("Show ML Analytics", value=True)
    show_feedback = st.checkbox("Show Feedback Loop", value=True)
    auto_refresh = st.checkbox("Auto Refresh (30s)", value=True)
    
    if auto_refresh:
        st.markdown(f"*Last updated: {datetime.now().strftime('%H:%M:%S')}*")
        st.session_state.refresh = True
    
    # ✅ ADD THIS NEW SECTION - ADMIN ACTIONS
    st.markdown("---")
    st.markdown("###  Admin Actions")
    
    admin_action = st.radio("Select Action", ["View", "Unblock IP", "Check IP Status"])
    
    if admin_action == "Unblock IP":
        st.markdown("####  Unlock Blocked IP")
        ip_to_unblock = st.text_input(
            "Enter IP to unblock",
            value="127.0.0.1",
            placeholder="e.g., 192.168.1.1"
        )
        
        col1, col2 = st.columns(2)
        
        with col1:
            if st.button(" Unlock IP", key="unlock_btn", use_container_width=True):
                try:
                    response = requests.post(
                        f"{WAF_API_URL}/admin/unblock-ip/{ip_to_unblock}",
                        timeout=5
                    )
                    
                    if response.status_code == 200:
                        data = response.json()
                        st.success(f"✅ {data.get('message')}")
                        time.sleep(1)
                        st.rerun()
                    else:
                        st.error(f"❌ Error: {response.status_code}")
                
                except Exception as e:
                    st.error(f"❌ Error: {str(e)}")
        
        with col2:
            if st.button(" View Blocked IPs", key="view_btn", use_container_width=True):
                try:
                    response = requests.get(
                        f"{WAF_API_URL}/admin/blocked-ips",
                        timeout=5
                    )
                    
                    if response.status_code == 200:
                        blocked_data = response.json()
                        st.json(blocked_data)
                    else:
                        st.error("Failed to fetch blocked IPs")
                
                except Exception as e:
                    st.error(f"Error: {str(e)}")
    
    elif admin_action == "Check IP Status":
        st.markdown("####  Check IP Status")
        ip_to_check = st.text_input(
            "Enter IP to check",
            value="127.0.0.1",
            placeholder="e.g., 192.168.1.1"
        )
        
        if st.button(" Check Status", use_container_width=True):
            try:
                response = requests.get(
                    f"{WAF_API_URL}/admin/check-ip/{ip_to_check}",
                    timeout=5
                )
                
                if response.status_code == 200:
                    data = response.json()
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        status = " BLOCKED" if data["is_blocked"] else "✅ ALLOWED"
                        st.metric("Status", status)
                    
                    with col2:
                        st.metric("Strikes", data["strikes"])
                    
                    st.json(data)
                else:
                    st.error("Failed to check IP status")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")

# ──────────────────────────────────────────────────────────────────────────────
# LOAD DATA
# ──────────────────────────────────────────────────────────────────────────────
df = load_logs()

if df.empty:
    st.warning(" No logs found. WAF is monitoring...")
    st.stop()

# Filter by time range
now = datetime.now()
if time_range == "Last Hour":
    cutoff = now - timedelta(hours=1)
elif time_range == "Last 24 Hours":
    cutoff = now - timedelta(days=1)
elif time_range == "Last 7 Days":
    cutoff = now - timedelta(days=7)
else:
    cutoff = datetime.min

df_filtered = df[df["Time"] >= cutoff].copy() if not df.empty else df

# ──────────────────────────────────────────────────────────────────────────────
# KEY METRICS
# ───────────────────────────���──────────────────────────────────────────────────
col1, col2, col3, col4, col5 = st.columns(5)

total_requests = len(df_filtered)
blocked_count = len(df_filtered[df_filtered["Event"] == "BLOCK"])
allowed_count = len(df_filtered[df_filtered["Event"] == "ALLOW"])
rate_limited = len(df_filtered[df_filtered["Event"] == "RATE_LIMITED"])
blocked_ips = len(df_filtered[df_filtered["Event"] == "BLOCKED_IP"])

with col1:
    st.metric(" Total Requests", total_requests, delta="requests")

with col2:
    st.metric("🚫 Blocked", blocked_count, 
              delta_color="inverse",
              delta=f"{(blocked_count/total_requests*100):.1f}%" if total_requests > 0 else "0%")

with col3:
    st.metric("✅ Allowed", allowed_count,
              delta=f"{(allowed_count/total_requests*100):.1f}%" if total_requests > 0 else "0%")

with col4:
    st.metric("⏱️ Rate Limited", rate_limited,
              delta_color="off")

with col5:
    st.metric("🔒 Banned IPs", blocked_ips,
              delta_color="inverse")

# ──────────────────────────────────────────────────────────────────────────────
# TAB INTERFACE
# ──────────────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    " Overview",
    "🔍 Traffic Analysis",
    " ML Analytics",
    " Feedback Loop",
    " Alerts",
    "Logs"
])

# ──────────────────────────────────────────────────────────────────────────────
# TAB 1: OVERVIEW
# ──────────────────────────────────────────────────────────────────────────────
with tab1:
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader(" Event Distribution")
        
        event_counts = df_filtered["Event"].value_counts()
        colors = ["#ff4d4d" if event == "BLOCK" else "#00d084" if event == "ALLOW" else "#ffd633"
                  for event in event_counts.index]
        
        fig = go.Figure(data=[go.Pie(
            labels=event_counts.index,
            values=event_counts.values,
            marker=dict(colors=colors),
            textposition="inside",
            textinfo="label+percent"
        )])
        fig.update_layout(height=400, showlegend=True)
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        st.subheader(" Requests Over Time")
        
        df_time = df_filtered.copy()
        df_time["Time_Rounded"] = df_time["Time"].dt.floor("5min")
        
        requests_per_interval = df_time.groupby(["Time_Rounded", "Event"]).size().unstack(fill_value=0)
        
        fig = go.Figure()
        
        for event in requests_per_interval.columns:
            color = "#ff4d4d" if event == "BLOCK" else "#00d084" if event == "ALLOW" else "#ffd633"
            fig.add_trace(go.Scatter(
                x=requests_per_interval.index,
                y=requests_per_interval[event],
                mode="lines+markers",
                name=event,
                line=dict(color=color, width=2)
            ))
        
        fig.update_layout(
            height=400,
            title="Requests per 5 Minutes",
            xaxis_title="Time",
            yaxis_title="Count"
        )
        st.plotly_chart(fig, use_container_width=True)
    
    # Threat score distribution
    st.subheader(" Threat Score Distribution")
    
    fig = go.Figure(data=[go.Histogram(
        x=df_filtered["Score"],
        nbinsx=30,
        marker=dict(color=df_filtered["Score"], colorscale="Reds", showscale=True)
    )])
    fig.update_layout(
        height=300,
        title="Score Distribution",
        xaxis_title="Threat Score",
        yaxis_title="Frequency"
    )
    st.plotly_chart(fig, use_container_width=True)

# ──────────────────────────────────────────────────────────────────────────────
# TAB 2: TRAFFIC ANALYSIS
# ──────────────────────────────────────────────────────────────────────────────
with tab2:
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Top Attacking IPs")
        
        attack_df = df_filtered[df_filtered["Event"] == "BLOCK"]
        if not attack_df.empty:
            top_ips = attack_df["IP"].value_counts().head(10)
            
            fig = go.Figure(data=[go.Bar(
                y=top_ips.index,
                x=top_ips.values,
                orientation="h",
                marker=dict(color=top_ips.values, colorscale="Reds", showscale=False)
            )])
            fig.update_layout(height=400, xaxis_title="Attack Count", yaxis_title="IP Address")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No attacks recorded")
    
    with col2:
        st.subheader("Top Triggered Rules")
        
        if not df_filtered.empty and df_filtered["Rules"].notna().any():
            rules_data = []
            for rules_str in df_filtered["Rules"]:
                if rules_str:
                    rules_data.extend(rules_str.split(","))
            
            rule_counts = Counter(rules_data)
            top_rules = dict(sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:10])
            
            if top_rules:
                fig = go.Figure(data=[go.Bar(
                    x=list(top_rules.keys()),
                    y=list(top_rules.values()),
                    marker=dict(color=list(top_rules.values()), colorscale="Oranges")
                )])
                fig.update_layout(height=400, xaxis_title="Rule Name", yaxis_title="Hits")
                fig.update_xaxes(tickangle=-45)
                st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No rule data available")
    
    # IP Investigation
    st.markdown("---")
    st.subheader("🔍 IP Investigation")
    
    unique_ips = df_filtered["IP"].unique()
    selected_ip = st.selectbox("Select IP to investigate", unique_ips)
    
    if selected_ip:
        ip_data = df_filtered[df_filtered["IP"] == selected_ip]
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("Total Requests", len(ip_data))
        with col2:
            blocked = len(ip_data[ip_data["Event"] == "BLOCK"])
            st.metric("Blocked", blocked)
        with col3:
            avg_score = ip_data["Score"].mean()
            st.metric("Avg Score", f"{avg_score:.1f}")
        
        st.write("**Activity Timeline:**")
        ip_timeline = ip_data.groupby("Event").size()
        st.bar_chart(ip_timeline)
        
        st.write("**Recent Activity:**")
        st.dataframe(ip_data[["Time", "Event", "Score", "Rules"]].tail(10), width='stretch')

# ──────────────────────────────────────────────────────────────────────────────
# TAB 3: ML ANALYTICS
# ──────────────────────────────────────────────────────────────────────────────
with tab3:
    if show_ml_metrics:
        st.subheader(" Machine Learning Anomaly Detection")
        
        ml_status = fetch_waf_api("/admin/ml-status")
        
        if ml_status:
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                status = "✅ Enabled" if ml_status.get("status") == "enabled" else "❌ Disabled"
                st.metric("ML Status", status)
            
            with col2:
                trained = "✅ Trained" if ml_status.get("model_trained") else "🔄 Training"
                st.metric("Model Status", trained)
            
            with col3:
                progress = ml_status.get("training_progress", 0) * 100
                st.metric("Training Progress", f"{progress:.1f}%")
            
            with col4:
                ips_tracked = ml_status.get("unique_ips_tracked", 0)
                st.metric("IPs Tracked", ips_tracked)
            
            st.write("---")
            
            # ML Anomaly Detection Breakdown
            col1, col2 = st.columns(2)
            
            with col1:
                st.metric("Request History Size", ml_status.get("request_history_size", 0))
            
            with col2:
                st.metric("Baseline Patterns", ml_status.get("baseline_patterns", 0))
            
            # ML anomalies from logs
            st.write("---")
            st.subheader(" ML Anomaly Events")
            
            ml_anomalies = df_filtered[df_filtered["Rules"].str.contains("ML_Anomaly", na=False)]
            
            if not ml_anomalies.empty:
                st.metric("ML Anomalies Detected", len(ml_anomalies))
                
                fig = go.Figure(data=[go.Scatter(
                    x=ml_anomalies["Time"],
                    y=ml_anomalies["Score"],
                    mode="markers",
                    marker=dict(
                        size=10,
                        color=ml_anomalies["Score"],
                        colorscale="Reds",
                        showscale=True
                    ),
                    text=ml_anomalies["IP"],
                    hovertemplate="<b>IP:</b> %{text}<br><b>Score:</b> %{y}<b>Time:</b> %{x}"
                )])
                fig.update_layout(height=400, title="ML Anomalies Timeline")
                st.plotly_chart(fig, use_container_width=True)
                
                st.write("**ML Anomaly Details:**")
                st.dataframe(ml_anomalies[["Time", "IP", "Score", "Duration", "Rules"]], width='stretch')
            else:
                st.info("No ML anomalies detected")
        else:
            st.warning("ML module not available or disabled")
    else:
        st.info("ML Analytics disabled in settings")

# ───────────────────────────────────────────────────────────────────────���──────
# TAB 4: FEEDBACK LOOP
# ──────────────────────────────────────────────────────────────────────────────
with tab4:
    if show_feedback:
        st.subheader(" Feedback Loop & Rule Suggestions")
        
        feedback_data = fetch_waf_api("/admin/feedback-analysis")
        
        if feedback_data and feedback_data.get("status") != "disabled":
            stats = feedback_data.get("statistics", {})
            suggested_rules = feedback_data.get("suggested_rules", [])
            
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Blocked Patterns", stats.get("total_blocked_patterns", 0))
            
            with col2:
                st.metric("Total Blocks", stats.get("total_blocks", 0))
            
            with col3:
                ready = stats.get("patterns_ready_for_rule", 0)
                st.metric("Ready for Rules", ready)
            
            with col4:
                pending = feedback_data.get("suggested_rules_count", 0)
                st.metric("Pending Rules", pending)
            
            st.write("---")
            
            # Most common blocks
            st.subheader(" Most Common Blocked Patterns")
            
            most_common = stats.get("most_common_blocks", {})
            if most_common:
                fig = go.Figure(data=[go.Bar(
                    x=list(most_common.keys()),
                    y=list(most_common.values()),
                    marker=dict(color=list(most_common.values()), colorscale="Viridis")
                )])
                fig.update_layout(height=300, xaxis_title="Pattern", yaxis_title="Block Count")
                st.plotly_chart(fig, use_container_width=True)
            
            st.write("---")
            st.subheader(" Suggested Rules")
            
            if suggested_rules:
                st.info(f"📌 {len(suggested_rules)} rule(s) pending review")
                
                for idx, rule in enumerate(suggested_rules):
                    with st.expander(f"**Rule #{idx + 1}:** {rule.get('name', 'Unknown')}"):
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.write(f"**Pattern:** `{rule.get('pattern', 'N/A')}`")
                            st.write(f"**Weight:** {rule.get('weight', 0)}")
                            st.write(f"**Occurrences:** {rule.get('occurrences', 0)}")
                        
                        with col2:
                            st.write(f"**Confidence:** {rule.get('confidence', 0):.2%}")
                            st.write(f"**Triggered by:** {rule.get('triggered_by_rule', 'N/A')}")
                            st.write(f"**Auto-generated:** {rule.get('auto_generated', False)}")
                        
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            if st.button(f"✅ Approve Rule #{idx + 1}", key=f"approve_{idx}", use_container_width=True):
                                response = requests.post(f"{WAF_API_URL}/admin/approve-rule/{idx}")
                                if response.status_code == 200:
                                    st.success("✅ Rule approved and added!")
                                    st.rerun()
                        
                        with col2:
                            if st.button(f"❌ Reject Rule #{idx + 1}", key=f"reject_{idx}", use_container_width=True):
                                response = requests.post(f"{WAF_API_URL}/admin/reject-rule/{idx}")
                                if response.status_code == 200:
                                    st.info("Rule rejected")
                                    st.rerun()
            else:
                st.success(" No pending suggestions")
        else:
            st.warning(" Feedback loop not available or disabled")
    else:
        st.info("Feedback Loop disabled in settings")

# ───���──────────────────────────────────────────────────────────────────────────
# TAB 5: ALERTS
# ──────────────────────────────────────────────────────────────────────────────
with tab5:
    st.subheader("Security Alerts")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        alert_threshold_score = st.slider("Alert if score >", 0, 20, 10)
    
    with col2:
        alert_threshold_count = st.slider("Alert if IP blocks >", 1, 20, 5)
    
    with col3:
        st.write("")  # Spacer
    
    # High-score alerts
    st.markdown("####  High Threat Score Alerts")
    
    high_score_alerts = df_filtered[df_filtered["Score"] > alert_threshold_score]
    if not high_score_alerts.empty:
        st.dataframe(
            high_score_alerts[["Time", "IP", "Event", "Score", "Rules"]].sort_values("Score", ascending=False),
            width='stretch'
        )
    else:
        st.success(f" No alerts with score > {alert_threshold_score}")
    
    # IP reputation alerts
    st.markdown("####  Repeat Offender Alerts")
    
    ip_counts = df_filtered[df_filtered["Event"] == "BLOCK"]["IP"].value_counts()
    repeat_offenders = ip_counts[ip_counts >= alert_threshold_count]
    
    if not repeat_offenders.empty:
        alert_df = pd.DataFrame({
            "IP Address": repeat_offenders.index,
            "Block Count": repeat_offenders.values,
            "Threat Level": ["🔴 Critical" if x >= 10 else "🟡 High" if x >= 5 else "🟠 Medium" 
                           for x in repeat_offenders.values]
        })
        st.dataframe(alert_df, width='stretch')
    else:
        st.success(f" No IPs with > {alert_threshold_count} blocks")
    
    # Fetch blocked IPs from API
    st.markdown("####  Currently Blocked IPs")
    
    blocked_ips_data = fetch_waf_api("/admin/blocked-ips")
    if blocked_ips_data and blocked_ips_data.get("blocked_ips"):
        blocked_list = blocked_ips_data["blocked_ips"]
        
        blocked_df = pd.DataFrame([
            {
                "IP": ip,
                "Reason": info.get("reason", "N/A"),
                "Banned At": info.get("banned_at", "N/A"),
                "Permanent": "✅" if info.get("permanent") else "⏱️ Temp",
                "Strikes": info.get("strikes", 0)
            }
            for ip, info in blocked_list.items()
        ])
        
        st.dataframe(blocked_df, width='stretch')
    else:
        st.success("✅ No blocked IPs")

# ──────────────────────────────────────────────────────────────────────────────
# TAB 6: DETAILED LOGS
# ──────────────────────────────────────────────────────────────────────────────
with tab6:
    st.subheader(" Full Event Logs")
    
    if df_filtered.empty:
        st.warning(" No logs available in selected time range")
    else:
        # Filters
        col1, col2, col3 = st.columns(3)
        
        with col1:
            event_filter = st.multiselect(
                "Filter by Event",
                df_filtered["Event"].unique(),
                default=list(df_filtered["Event"].unique())
            )
        
        with col2:
            # Safe min/max handling for Score slider
            score_values = df_filtered["Score"].dropna()
            
            if len(score_values) > 0:
                score_min = int(score_values.min())
                score_max = int(score_values.max())
                
                # Ensure min < max
                if score_min >= score_max:
                    score_max = score_min + 10
                
                score_range = st.slider(
                    "Score Range", 
                    score_min, 
                    score_max,
                    (score_min, score_max)
                )
            else:
                score_range = (0, 20)
        
        with col3:
            search_ip = st.text_input("Search IP", "")
        
        # Apply filters
        filtered_logs = df_filtered[df_filtered["Event"].isin(event_filter)]
        filtered_logs = filtered_logs[
            (filtered_logs["Score"] >= score_range[0]) & 
            (filtered_logs["Score"] <= score_range[1])
        ]
        
        if search_ip:
            filtered_logs = filtered_logs[filtered_logs["IP"].str.contains(search_ip, na=False)]
        
        # Display with severity coloring
        st.write(f"**Showing {len(filtered_logs)} of {len(df_filtered)} logs**")
        
        if filtered_logs.empty:
            st.info("No logs match the selected filters")
        else:
            # Format for display
            display_df = filtered_logs[["Time", "Event", "IP", "Path", "Score", "Rules", "Duration"]].copy()
            display_df["Time"] = display_df["Time"].dt.strftime("%Y-%m-%d %H:%M:%S")
            display_df["Severity"] = display_df["Score"].apply(lambda x: severity_label(x))
            
            st.dataframe(
                display_df.sort_values("Time", ascending=False),
                width='stretch',
                height=600
            )
            
            # Export logs
            st.write("---")
            st.subheader("Export Logs")
            
            col1, col2 = st.columns(2)
            
            with col1:
                csv = display_df.to_csv(index=False)
                st.download_button(
                    label="Download as CSV",
                    data=csv,
                    file_name=f"waf_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv"
                )
            
            with col2:
                json_data = display_df.to_json(orient="records", indent=2)
                st.download_button(
                    label="Download as JSON",
                    data=json_data,
                    file_name=f"waf_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json"
                )

# ──────────────────────────────────────────────────────────────────────────────
# FOOTER
# ──────────────────────────────────────────────────────────────────────────────
st.markdown("---")

col1, col2, col3 = st.columns(3)

with col1:
    waf_status = fetch_waf_api("/health")
    if waf_status:
        st.success("WAF Online")
    else:
        st.error(" WAF Offline")

with col2:
    st.info(f" Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

with col3:
    if st.button(" Refresh Dashboard"):
        st.rerun()

st.markdown("*WAF Dashboard ... Monitoring & Analytics*")