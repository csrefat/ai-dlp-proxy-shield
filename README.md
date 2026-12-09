# 🛡️ AI/API DLP Proxy Shield (v3.1)

A zero-dependency, pure Python **Bidirectional OSI Layer-7 Security & Data Loss Prevention (DLP) Proxy** engineered to protect enterprise AI APIs and cloud backends from sensitive credential leaks, obfuscated injection attacks, and repeat intruders.

## 🚀 Core Security Capabilities

1. **Outbound Secret Redaction (DLP + Shannon Entropy):** Automatically detects and redacts API keys (`sk-...`, `AKIA...`), database URIs, custom organizational keywords, and high-entropy random strings (`> 4.2 bits`) before prompts leave the local network.
2. **Two-Way AI Response Shield:** Inspects return payloads coming back from the AI/Cloud backend to prevent accidental exposure of internal passwords or configuration secrets.
3. **Anti-Evasion & Base64 Decoder:** Normalizes symbol-obfuscated payloads and decodes Base64 strings prior to Intrusion Prevention System (IPS) inspection to stop encoded SQLi and Prompt Injection attacks.
4. **Deception Honey-Token Trap (2-Strike FSM):** Isolates repeat offenders after 2 strikes and serves realistic decoy API keys (`sk-honeypot-decoy-trace-7741`) while keeping the real backend untouched.
5. **Live Custom DLP Rule Builder & Telemetry:** Zero-code rule creation persisted in SQLite (`dlp_audit.db`), real-time risk/latency canvas graphing, REST API gateway endpoint (`POST /inspect`), and one-click CSV forensic report export.

## ▶️ How to Run

```bash
python3 dlp_web_dashboard.py
