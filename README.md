# 🛡️ SOC Analyzer Pro

Premium SIEM-Inspired Security Log Analysis Dashboard

SOC Analyzer Pro is a cybersecurity web application built with Python and Streamlit that helps analyze security logs, simulate attack scenarios, detect suspicious behavior, enrich alerts with threat intelligence, and generate incident reports.

It is designed as a portfolio project inspired by real Security Operations Center (SOC) workflows such as log monitoring, alert triage, investigation, and reporting.

---

## 🌐 Live Demo

Open App: `https://soc-analyzer-pro.streamlit.app/`

---

## 📌 Key Features

### 🔍 Log Analysis

* Upload `.log`, `.txt`, or `.csv` files
* Parse security events from uploaded logs
* Search suspicious IP addresses
* Filter alerts by severity

### 🚨 Threat Detection

* Brute-force login attempt detection
* Port scan detection
* Repeated suspicious source activity detection
* Rule-based alert generation

### 🕵️ Threat Intelligence Lookup

* Built-in IP reputation database
* Enrich suspicious IP alerts with threat context
* Identify scanners, malicious sources, and known suspicious hosts

### ⚡ Attack Simulation

* One-click demo scenarios:

  * Brute Force Demo
  * Port Scan Demo
  * Mixed Threat Demo
* Custom attack scenario generator with adjustable parameters

### 📊 Security Dashboard

* Premium dark-themed UI
* Severity donut chart
* Top suspicious IP leaderboard
* Failed login and scan activity tables
* Matching raw log viewer

### 📄 Reporting

* Download PDF incident reports
* Summary of findings and alerts

## 🛠️ Tech Stack

* Python
* Streamlit
* Pandas
* Plotly
* ReportLab
* Git & GitHub

---

## 🚀 Run Locally

```bash
git clone https://github.com/YOUR_USERNAME/SOC-Analyzer-Pro.git
cd SOC-Analyzer-Pro
pip install -r requirements.txt
python3 -m streamlit run app.py
```

---

## 📁 Project Structure

```text
SOC-Analyzer-Pro/
│── app.py
│── requirements.txt
│── threat_intel.csv
│── README.md
│── .streamlit/
│   └── config.toml
```

---

## 🎯 Use Cases

* SOC Analyst portfolio project
* Cybersecurity student showcase
* Security log investigation demo
* Threat detection simulation
* Incident reporting workflow demo

---

## 📈 Future Improvements

* Windows Event Log support
* Threat intelligence API integration
* MITRE ATT&CK mapping
* Email / Telegram alerts
* Multi-user case management
* Real-time monitoring agents

---

## 👤 Author

Built by 0xSAI as a cybersecurity portfolio project focused on SOC analyst and detection engineering concepts.

---

## ⭐ If You Like This Project

Star the repository and share feedback. The internet runs on validation and electricity.
