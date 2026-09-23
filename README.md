# 🛡️ Cyber Sentinel: Next-Gen Port Scanner & Defensive Security Auditor

<div align="center">

![Python Version](https://img.shields.io/badge/python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(Standard%20Lib)-10B981?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-00F0FF?style=for-the-badge)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-7C3AED?style=for-the-badge)
![Web Dashboard](https://img.shields.io/badge/GUI-Real--Time%20Web%20Dashboard-FF007F?style=for-the-badge)

<p align="center">
  <strong>A high-performance, asynchronous network diagnostic scanner and automated defensive security posture auditor equipped with a real-time Cyber Security Web Dashboard.</strong>
</p>

[Quick Start](#-quick-start) •
[Web Dashboard](#-web-dashboard-tour) •
[CLI Cheatsheet](#-cli-usage--cheatsheet) •
[Security Scorecard](#-how-the-security-scorecard-works) •
[Architecture](#-project-structure) •
[Docker](#-docker-deployment)

</div>

---

## 🌟 Why Cyber Sentinel?

Most basic port scanners only tell you whether a port is `OPEN` or `CLOSED`. **Cyber Sentinel** takes network reconnaissance a step further by transforming raw socket data into **actionable defensive intelligence**:

- ⚡ **Dual Scanning Engines**: Toggle between an ultra-fast non-blocking **`AsyncIO`** engine and a concurrent **Multi-Threaded** worker pool (`ThreadPoolExecutor`).
- 🌐 **Zero External Dependencies**: Engineered 100% using Python's native standard library (`socket`, `asyncio`, `ssl`, `ipaddress`, `http.server`). Runs everywhere immediately without `pip install`.
- 📊 **Real-Time Web Dashboard**: A cyber-themed dark-mode dashboard with live Server-Sent Events (SSE) streaming, progress gauges, and table filtering.
- 🛡️ **Defensive Risk Scorecard**: Automatically evaluates discovered services against known vulnerability profiles, assigning a security letter grade (**A+ through F**) with tailored hardening remediation advice.
- 🔒 **SSL/TLS & Protocol Inspection**: Extracts certificate issuer, expiration dates, days remaining, and Subject Alternative Names (SANs) on HTTPS ports, alongside service banner grabbing.
- 📡 **Dual TCP & UDP Probing**: Supports both TCP connect scanning and tailored UDP service probes (DNS 53, NTP 123, SNMP 161).
- 📑 **Comprehensive Reporting**: Generates standalone, styled dark-mode HTML reports, plus structured JSON and CSV exports.

---

## 🚀 Quick Start

### Option 1: Launch the Real-Time Web Dashboard (Recommended)

1. **Start the local server**:
   ```bash
   python web_server.py --port 5000
   ```

2. **Open in your browser**:
   👉 **[http://localhost:5000](http://localhost:5000)**

3. Select a preset (e.g. `Localhost (127.0.0.1)` or `Web & Databases`), choose your engine, and click **🚀 Launch Security Scan**.

---

### Option 2: Command-Line Interface (CLI Mode)

Run high-speed scans directly from your terminal:

```bash
# 1. Ultra-fast AsyncIO scan on common ports with an HTML audit report
python port_scanner.py -t 127.0.0.1 --common --engine async --html report.html

# 2. Scan a custom port range with 100 concurrent workers
python port_scanner.py -t 192.168.1.1 -p 1-1024 --threads 100 --timeout 0.8

# 3. Scan a CIDR subnet for exposed database and web ports
python port_scanner.py -t 192.168.1.0/29 -p 80,443,3306,5432,6379,27017

# 4. Perform a UDP probe scan (DNS, NTP, SNMP)
python port_scanner.py -t 127.0.0.1 -p 53,123,161 --udp
```

---

### Option 3: Interactive Wizard Mode

If you prefer an interactive step-by-step terminal prompt:
```bash
python port_scanner.py -i
```
*(Or simply run `python port_scanner.py` with no arguments)*.

---

## 🖥️ Web Dashboard Tour

The Web GUI is designed for cybersecurity monitoring and live demonstration:

```
+-------------------------------------------------------------------------------+
|  🛡️ CYBER SENTINEL                      [● Engine Ready]                     |
+-------------------------------------------------------------------------------+
|  ⚡ SCAN TARGET & PARAMETERS                                                   |
|  Target: [ 127.0.0.1 ]   Ports: [ 22,80,443,3306 ]   [x] Common Ports (~38)   |
|  Presets: [Localhost] [Web & Databases] [Remote Access] [Top 1-100]           |
|  Engine: [⚡ AsyncIO Engine]   Concurrency: [ 50 ]   Timeout: [ 1.0s ]        |
|  [ 🚀 Launch Security Scan ]                                                  |
+-------------------------------------------------------------------------------+
|  📊 Progress: [====================--------------------] 50% (3 Open Ports)   |
+-------------------------------------------------------------------------------+
|  [ Grade A ]        [ 🟢 3 Open Ports ]    [ 🛡️ 1 High Risk ]   [ ⏱️ 2.05s ]  |
+-------------------------------------------------------------------------------+
|  🛡️ IDENTIFIED SECURITY FINDINGS & REMEDIATION                                 |
|  [HIGH] Port 3306: Publicly Exposed MySQL Database                            |
|  Remediation: Set 'bind-address = 127.0.0.1' and enforce VPN/SSH tunneling.   |
+-------------------------------------------------------------------------------+
|  📡 DISCOVERED NETWORK PORTS & SERVICES                     [HTML] [JSON] [CSV]|
|  Port/Proto    State    Service       Banner / TLS Information                |
|  80/tcp        OPEN     HTTP          HTTP/1.1 200 OK                         |
|  443/tcp       OPEN     HTTPS         🔒 TLS: *.domain.com (182d remaining)   |
|  3306/tcp      OPEN     MySQL [HIGH]  Server handshake version 8.0.33         |
+-------------------------------------------------------------------------------+
|  🖥️ Live Execution Logs (Streaming via Server-Sent Events)                    |
+-------------------------------------------------------------------------------+
```

---

## 📋 CLI Usage & Cheatsheet

### Command Reference

| Flag | Argument | Default | Description |
|---|:---:|:---:|---|
| `-t`, `--target` | `<target>` | *Required* | Target hostname, IPv4 address, or CIDR block (e.g. `192.168.1.0/29`) |
| `-p`, `--ports` | `<ports>` | `""` | Ports to scan: single (`80`), range (`1-1024`), or list (`22,80,443`) |
| `--common` | Flag | `False` | Scan preset of ~38 well-known network service ports |
| `--engine` | `async` / `threads` | `async` | Scanning architecture: `async` (AsyncIO) or `threads` (ThreadPoolExecutor) |
| `--udp` | Flag | `False` | Perform UDP scanning with protocol-specific payloads |
| `--threads` | `<int>` | `50` | Maximum worker concurrency (1–500) |
| `--timeout` | `<float>` | `1.0` | Connection timeout per port in seconds |
| `--no-banner` | Flag | `False` | Disable banner grabbing and SSL inspection |
| `--html` | `<file>` | `None` | Generate a standalone styled dark-mode HTML report |
| `-oJ`, `--json` | `<file>` | `None` | Export results to a structured JSON file |
| `-oC`, `--csv` | `<file>` | `None` | Export results to a CSV file |
| `--log-file` | `<file>` | `None` | Write timestamped execution logs to file |
| `-v`, `--verbose` | Flag | `False` | Enable detailed debug logs in terminal |
| `--show-all` | Flag | `False` | Display closed ports in table alongside open ports |
| `-i`, `--interactive` | Flag | `False` | Launch interactive wizard menu |

---

## 🛡️ How the Security Scorecard Works

Cyber Sentinel audits open ports against a built-in defensive rulebase:

```
  Starting Score: 100 Points
  
  [CRITICAL]  -30 pts  | Unencrypted Telnet (23), Unauthenticated Redis (6379), MongoDB (27017)
  [HIGH]      -15 pts  | Cleartext FTP (21), Exposed SMB (445), MSSQL (1433), MySQL (3306), RDP (3389)
  [MEDIUM]    -8 pts   | Microsoft RPC (135), NetBIOS (139)
  [LOW]       -3 pts   | Plaintext HTTP (80) without forced HTTPS redirect
```

### Grade Scale
- **A+ / A (90–100%)**: Excellent security posture. Minimal unnecessary exposure.
- **B (80–89%)**: Good posture; only standard services exposed.
- **C (70–79%)**: Moderate risk; potential administrative or internal services exposed to external networks.
- **D / F (<70%)**: High / Critical risk; unencrypted credentials or exposed database servers detected.

---

## 📂 Project Structure

```
Port Scanner/
├── port_scanner.py          # Unified core engine (AsyncIO, Threads, SSL, UDP, Scorecard)
├── web_server.py            # Local HTTP API server with Server-Sent Events (SSE)
├── web/                     # Visual Frontend Web Application
│   ├── index.html           # Dashboard UI markup & layout
│   ├── style.css            # Custom cyber glassmorphism design system
│   └── app.js               # Reactive client: SSE streaming, live charts & table filtering
├── test_enhanced_scanner.py # Automated unit & integration test suite
├── Dockerfile               # Production container packaging (Alpine Linux)
├── pyproject.toml           # Packaging configuration & CLI entry points
├── .github/
│   └── workflows/
│       └── ci.yml           # Cross-platform automated CI matrix
├── .gitignore               # Clean repository exclusions
└── README.md                # Comprehensive documentation
```

---

## 🐳 Docker Deployment

Run the complete suite inside an isolated Docker container with zero setup:

```bash
# 1. Build the image
docker build -t cyber-sentinel .

# 2. Run the container
docker run -d -p 5000:5000 --name sentinel-scanner cyber-sentinel

# 3. Access in browser
http://localhost:5000
```

---

## 🧪 Automated Testing

A comprehensive automated test suite is included in `test_enhanced_scanner.py`. It starts ephemeral local mock TCP listeners on `127.0.0.1` to safely verify:
- AsyncIO vs Threaded engine parity
- Banner grabbing and SSL inspection
- CIDR subnet parsing
- Defensive risk score calculations
- HTML report generation

Run tests locally:
```bash
python -m unittest test_enhanced_scanner.py -v
```

---

## ⚖️ Ethical & Legal Disclaimer

> [!WARNING]
> This tool is developed strictly for **authorized network diagnostics**, **defensive security auditing**, and **educational cybersecurity research**.
> Scanning target systems or networks without prior explicit, written authorization from the owner is illegal and unethical. The authors and contributors assume no liability for misuse.
