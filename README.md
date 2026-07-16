# 🛡️ SentinelShield3

> **Enterprise Intrusion Detection System (IDS), Endpoint Detection & Response (EDR), Threat Intelligence, and Web Protection Platform**

---

## Overview

SentinelShield3 is a modular cybersecurity platform designed to monitor endpoints, inspect network traffic, detect malicious activity, enrich indicators with threat intelligence, automate incident response, and provide a live monitoring dashboard.

This project is intended for learning, research, portfolio development, and demonstrating practical cybersecurity engineering skills.

---

## Key Features

### Network Security
- Packet Capture
- Port Scan Detection
- Brute Force Detection
- ARP Spoofing Detection
- DNS Monitoring

### Endpoint Security
- Process Monitoring
- File Integrity Monitoring
- CPU / RAM / Disk Monitoring

### Threat Intelligence
- VirusTotal Integration
- AbuseIPDB Integration
- IOC Reputation
- MITRE ATT&CK Mapping

### Malware Detection
- YARA Rules
- SHA256 Hashing
- Signature Detection

### Incident Response
- Automatic IP Blocking
- File Quarantine
- Incident Reports
- Alert Notifications

### Dashboard
- Live Alerts
- System Statistics
- Active Processes
- Network Connections
- Charts & Reports

---

## Project Structure

```text
SentinelShield3/
├── app/
├── logs/
├── reports/
├── storage/
├── docs/
├── tests/
├── yara_rules/
├── sigma_rules/
└── ...
```

---

## Tech Stack

- Python 3.12+
- FastAPI
- SQLAlchemy
- SQLite
- Scapy
- psutil
- Watchdog
- YARA
- Chart.js
- Docker

---

## Installation

```bash
git clone https://github.com/yourusername/SentinelShield3.git

cd SentinelShield3

python -m venv .venv

source .venv/bin/activate
```

Windows:

```powershell
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run:

```bash
python main.py
```

---

## Project Goals

- Learn Detection Engineering
- Learn Endpoint Security
- Build an Enterprise IDS
- Understand Threat Intelligence
- Practice Incident Response
- Build a Portfolio-Ready Cybersecurity Project

---

## License

MIT License

---

## Author

**Gourav Kumar**

B.Tech CSE  
Cybersecurity Enthusiast  
SOC Analyst Aspirant