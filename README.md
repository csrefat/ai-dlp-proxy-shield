# AI/API DLP Proxy Shield v1.0

A lightweight, Layer-7 Application Security Proxy built in pure Python to prevent sensitive data leaks (DLP) and block inbound injection attacks (IPS) in real time.

## Core Features
- **Data Loss Prevention (DLP):** Detects and redacts API keys (`OpenAI`, `AWS`), private tokens, and high-entropy secrets using Regex and Shannon Entropy before payloads leave the network.
- **Intrusion Prevention System (IPS):** Intercepts and blocks Prompt Injection, SQL Injection, and XSS payloads (`HTTP 403 Forbidden`).
- **Automated IP Quarantine:** Automatically blacklists repeated offenders after 2 security strikes with admin override controls.
- **Cyber-SOC Web Dashboard:** Real-time packet inspection visualizer, traffic metrics, and security audit logs.

## How to Run
```bash
python dlp_web_dashboard.py
