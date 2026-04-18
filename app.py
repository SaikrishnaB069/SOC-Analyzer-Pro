import streamlit as st
import pandas as pd
import plotly.express as px
import re
import io
import random
from datetime import datetime
from reportlab.pdfgen import canvas

# ---------------------------------------------------
# PAGE CONFIG
# ---------------------------------------------------
st.set_page_config(
    page_title="SOC Analyzer Pro",
    layout="wide"
)

st.title("🛡️ SOC Analyzer Pro")
st.caption(
    "Premium SIEM-Inspired Security Log Analysis Dashboard"
)

# ---------------------------------------------------
# LOAD THREAT INTEL
# ---------------------------------------------------
try:
    intel_df = pd.read_csv("threat_intel.csv")
    intel_map = dict(
        zip(
            intel_df["ip"],
            intel_df["reputation"]
        )
    )
except:
    intel_map = {}

# ---------------------------------------------------
# SIDEBAR
# ---------------------------------------------------
st.sidebar.title("⚙️ Controls")

search_ip = st.sidebar.text_input(
    "Search IP Address"
)

severity_filter = st.sidebar.selectbox(
    "Severity Filter",
    ["ALL", "HIGH", "MEDIUM"]
)

st.sidebar.divider()

st.sidebar.subheader("⚡ Quick Demo Logs")

demo_mode = None

if st.sidebar.button("Brute Force Demo"):
    demo_mode = "brute"

if st.sidebar.button("Port Scan Demo"):
    demo_mode = "scan"

if st.sidebar.button("Mixed Threat Demo"):
    demo_mode = "mixed"

st.sidebar.divider()

st.sidebar.subheader("🧪 Custom Scenario Builder")

num_attackers = st.sidebar.slider(
    "Number of Attackers",
    1,
    10,
    3
)

failed_events = st.sidebar.slider(
    "Failed Attempts per IP",
    0,
    20,
    5
)

scan_events = st.sidebar.slider(
    "Scan Events per IP",
    0,
    20,
    5
)

custom_generate = st.sidebar.button(
    "Generate Custom Logs"
)

st.sidebar.divider()

uploaded_file = st.file_uploader(
    "Upload Security Log File",
    type=["log", "txt", "csv"]
)

# ---------------------------------------------------
# HELPERS
# ---------------------------------------------------
def random_ip():
    return (
        str(random.randint(1, 255)) + "."
        + str(random.randint(1, 255)) + "."
        + str(random.randint(1, 255)) + "."
        + str(random.randint(1, 255))
    )


def generate_demo_logs(mode):

    logs = []

    if mode == "brute":

        ip = random_ip()

        for _ in range(8):
            logs.append(
                f"Failed password for admin from {ip}"
            )

    elif mode == "scan":

        ip = random_ip()

        for port in [21, 22, 80, 443, 3389]:
            logs.append(
                f"Connection attempt from {ip} scanned port {port}"
            )

    elif mode == "mixed":

        ip1 = random_ip()
        ip2 = random_ip()

        for _ in range(6):
            logs.append(
                f"Failed password for root from {ip1}"
            )

        for port in [21, 22, 80, 8080]:
            logs.append(
                f"Connection attempt from {ip2} scanned port {port}"
            )

    return logs


def generate_custom_logs(
    attackers,
    failed_count,
    scan_count
):

    logs = []

    for _ in range(attackers):

        ip = random_ip()

        for _ in range(failed_count):
            logs.append(
                f"Failed password for user from {ip}"
            )

        for _ in range(scan_count):

            port = random.choice(
                [21, 22, 23, 80, 443, 445, 3389]
            )

            logs.append(
                f"Connection attempt from {ip} scanned port {port}"
            )

    random.shuffle(logs)

    return logs


# ---------------------------------------------------
# INPUT SOURCE
# ---------------------------------------------------
lines = []

if uploaded_file is not None:

    if uploaded_file.name.lower().endswith(".csv"):

        df_csv = pd.read_csv(uploaded_file)

        lines = df_csv.astype(str).agg(
            " ".join,
            axis=1
        ).tolist()

    else:

        lines = uploaded_file.read().decode(
            "utf-8",
            errors="ignore"
        ).splitlines()

elif demo_mode is not None:

    lines = generate_demo_logs(demo_mode)

elif custom_generate:

    lines = generate_custom_logs(
        num_attackers,
        failed_events,
        scan_events
    )

# ---------------------------------------------------
# MAIN ANALYSIS
# ---------------------------------------------------
if lines:

    failed_login = {}
    port_scan = {}
    raw_logs = []
    alerts = []

    failed_words = [
        "failed password",
        "login failed",
        "authentication failed",
        "failed to log on",
        "invalid password"
    ]

    scan_words = [
        "port scan",
        "scanned port",
        "probe",
        "connection attempt"
    ]

    for line in lines:

        raw_logs.append(line)

        text = line.lower()

        match = re.search(
            r'(\d+\.\d+\.\d+\.\d+)',
            line
        )

        ip = None

        if match:
            ip = match.group(1)

        if ip:

            for word in failed_words:

                if word in text:

                    failed_login[ip] = (
                        failed_login.get(ip, 0) + 1
                    )
                    break

            for word in scan_words:

                if word in text:

                    port_scan[ip] = (
                        port_scan.get(ip, 0) + 1
                    )
                    break

    # ALERTS
    for ip, count in failed_login.items():

        if count >= 3:

            alerts.append({
                "severity": "HIGH",
                "ip": ip,
                "message":
                f"Brute-force suspected ({count} failures)"
            })

    for ip, count in port_scan.items():

        if count >= 3:

            alerts.append({
                "severity": "MEDIUM",
                "ip": ip,
                "message":
                f"Port scan suspected ({count} events)"
            })

    # FILTER ALERTS
    filtered_alerts = []

    for alert in alerts:

        severity_ok = (
            severity_filter == "ALL"
            or alert["severity"] == severity_filter
        )

        ip_ok = (
            search_ip == ""
            or search_ip in alert["ip"]
        )

        if severity_ok and ip_ok:
            filtered_alerts.append(alert)

    # ---------------------------------------------------
    # METRICS
    # ---------------------------------------------------
    a, b, c = st.columns(3)

    a.metric(
        "🚨 Total Alerts",
        len(filtered_alerts)
    )

    b.metric(
        "🔑 Failed Login Sources",
        len(failed_login)
    )

    c.metric(
        "📡 Scan Sources",
        len(port_scan)
    )

    st.divider()

    # ---------------------------------------------------
    # ALERTS
    # ---------------------------------------------------
    st.subheader("🚨 Active Threat Alerts")

    if filtered_alerts:

        for alert in filtered_alerts:

            msg = (
                f'{alert["severity"]} | '
                f'{alert["ip"]} | '
                f'{alert["message"]}'
            )

            if alert["severity"] == "HIGH":
                st.error(msg)
            else:
                st.warning(msg)

    else:
        st.success(
            "No matching alerts found."
        )

    st.divider()

    # ---------------------------------------------------
    # THREAT INTEL
    # ---------------------------------------------------
    st.subheader("🕵️ Threat Intelligence Lookup")

    intel_rows = []
    seen_ips = set()

    for alert in filtered_alerts:

        ip = alert["ip"]

        if ip not in seen_ips:

            reputation = intel_map.get(
                ip,
                "No Known Match"
            )

            intel_rows.append({
                "IP Address": ip,
                "Reputation": reputation
            })

            seen_ips.add(ip)

    if intel_rows:

        df_intel = pd.DataFrame(intel_rows)

        st.dataframe(
            df_intel,
            use_container_width=True
        )

    else:
        st.write(
            "No suspicious IPs available."
        )

    st.divider()

    # ---------------------------------------------------
    # CHARTS
    # ---------------------------------------------------
    c1, c2 = st.columns(2)

    with c1:

        high_count = sum(
            1 for x in filtered_alerts
            if x["severity"] == "HIGH"
        )

        med_count = sum(
            1 for x in filtered_alerts
            if x["severity"] == "MEDIUM"
        )

        df_sev = pd.DataFrame({
            "Severity": ["HIGH", "MEDIUM"],
            "Count": [high_count, med_count]
        })

        fig1 = px.pie(
            df_sev,
            names="Severity",
            values="Count",
            hole=0.65,
            title="Threat Severity Overview"
        )

        fig1.update_layout(
            template="plotly_dark"
        )

        st.plotly_chart(
            fig1,
            use_container_width=True
        )

    with c2:

        top_ips = {}

        for ip, count in failed_login.items():
            top_ips[ip] = (
                top_ips.get(ip, 0) + count
            )

        for ip, count in port_scan.items():
            top_ips[ip] = (
                top_ips.get(ip, 0) + count
            )

        if top_ips:

            df_ip = pd.DataFrame(
                list(top_ips.items()),
                columns=[
                    "IP Address",
                    "Events"
                ]
            )

            df_ip = df_ip.sort_values(
                by="Events",
                ascending=True
            )

            fig2 = px.bar(
                df_ip,
                x="Events",
                y="IP Address",
                orientation="h",
                title="Top Suspicious IPs"
            )

            fig2.update_layout(
                template="plotly_dark"
            )

            st.plotly_chart(
                fig2,
                use_container_width=True
            )

    st.divider()

    # ---------------------------------------------------
    # TABLES
    # ---------------------------------------------------
    t1, t2 = st.columns(2)

    with t1:

        st.subheader(
            "🔑 Failed Login Table"
        )

        if failed_login:

            df1 = pd.DataFrame(
                list(failed_login.items()),
                columns=[
                    "IP Address",
                    "Attempts"
                ]
            )

            st.dataframe(
                df1,
                use_container_width=True
            )

        else:
            st.write(
                "No failed logins."
            )

    with t2:

        st.subheader(
            "📡 Port Scan Table"
        )

        if port_scan:

            df2 = pd.DataFrame(
                list(port_scan.items()),
                columns=[
                    "IP Address",
                    "Scans"
                ]
            )

            st.dataframe(
                df2,
                use_container_width=True
            )

        else:
            st.write(
                "No scans."
            )

    st.divider()

    # ---------------------------------------------------
    # RAW LOGS
    # ---------------------------------------------------
    st.subheader("🧾 Matching Raw Logs")

    found = False

    for line in raw_logs:

        if search_ip == "" or search_ip in line:

            st.text(line)
            found = True

    if not found:
        st.write(
            "No matching logs."
        )

    st.divider()

    # ---------------------------------------------------
    # PDF REPORT
    # ---------------------------------------------------
    buffer = io.BytesIO()

    pdf = canvas.Canvas(buffer)

    pdf.setFont(
        "Helvetica-Bold",
        16
    )

    pdf.drawString(
        50,
        800,
        "SOC Analyzer Pro Incident Report"
    )

    pdf.setFont(
        "Helvetica",
        10
    )

    pdf.drawString(
        50,
        780,
        "Generated: "
        + datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )

    pdf.drawString(
        50,
        760,
        "Total Alerts: "
        + str(len(filtered_alerts))
    )

    y = 730

    for alert in filtered_alerts:

        pdf.drawString(
            50,
            y,
            f'{alert["severity"]} | '
            f'{alert["ip"]} | '
            f'{alert["message"]}'
        )

        y -= 20

        if y < 50:
            pdf.showPage()
            y = 800

    pdf.drawString(
        50,
        y - 20,
        "End of Report"
    )

    pdf.save()

    buffer.seek(0)

    st.download_button(
        "📄 Download PDF Report",
        data=buffer,
        file_name="incident_report.pdf",
        mime="application/pdf"
    )

else:
    st.info(
        "Upload a log file or generate demo logs to begin analysis."
    )