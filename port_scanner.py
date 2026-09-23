#!/usr/bin/env python3
"""
Next-Gen Python Port Scanner & Security Audit Suite
===================================================
A high-performance, asynchronous and multi-threaded network scanner with:
- Dual Asynchronous (asyncio) & Multi-Threaded scanning engines
- Subnet & CIDR multi-target scanning (ipaddress)
- Deep Protocol & SSL/TLS certificate inspection (ssl)
- Dual TCP & UDP scanning
- Automated Defensive Security Posture & Risk Scorecard (Grades A+ to F)
- Standalone interactive HTML report generator
- JSON & CSV export suite, Python logging, CLI arguments & Interactive menu
"""

import argparse
import asyncio
import concurrent.futures
import csv
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Comprehensive dictionary of well-known common ports
COMMON_PORTS: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    119: "NNTP",
    123: "NTP",
    135: "MS-RPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    194: "IRC",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

# Insecurity risk definitions for security posture analysis
SERVICE_RISK_MAP = {
    21: {
        "severity": "HIGH",
        "title": "Unencrypted FTP In Cleartext",
        "desc": "Transfers credentials and data unencrypted over the wire.",
        "remediation": "Replace with SFTP (SSH Port 22) or FTPS with explicit TLS."
    },
    23: {
        "severity": "CRITICAL",
        "title": "Legacy Telnet Cleartext Protocol",
        "desc": "Transmits passwords and commands without cryptographic protection.",
        "remediation": "Immediately disable Telnet and migrate to SSH."
    },
    69: {
        "severity": "HIGH",
        "title": "Unauthenticated TFTP Service",
        "desc": "Trivial File Transfer Protocol provides zero authentication or encryption.",
        "remediation": "Restrict access via host firewall or replace with authenticated transfer."
    },
    80: {
        "severity": "LOW",
        "title": "Unencrypted HTTP Service",
        "desc": "Web traffic is served over plaintext HTTP.",
        "remediation": "Redirect HTTP traffic to HTTPS (port 443) and enable HSTS."
    },
    135: {
        "severity": "MEDIUM",
        "title": "Exposed Microsoft RPC Endpoint",
        "desc": "Remote Procedure Call mapper exposed; often targeted for lateral movement.",
        "remediation": "Block external WAN access to port 135 using firewalls."
    },
    139: {
        "severity": "MEDIUM",
        "title": "Exposed NetBIOS Session Service",
        "desc": "NetBIOS can leak domain user accounts and host information.",
        "remediation": "Disable NetBIOS over TCP/IP or isolate on private network segments."
    },
    445: {
        "severity": "HIGH",
        "title": "Exposed SMB File Sharing",
        "desc": "Direct host SMB service; vulnerable to credential attacks and relay exploits.",
        "remediation": "Never expose SMB to public networks; enforce SMB signing and SMB encryption."
    },
    1433: {
        "severity": "HIGH",
        "title": "Publicly Exposed Microsoft SQL Server",
        "desc": "Database listening on network interface; vulnerable to brute-force.",
        "remediation": "Bind MSSQL to localhost or enforce private VPN / IP allowlisting."
    },
    3306: {
        "severity": "HIGH",
        "title": "Publicly Exposed MySQL Database",
        "desc": "Database service accessible from remote networks.",
        "remediation": "Set 'bind-address = 127.0.0.1' and tunnel through SSH/VPN."
    },
    3389: {
        "severity": "HIGH",
        "title": "Exposed Remote Desktop Protocol (RDP)",
        "desc": "Frequent vector for ransomware attacks via credential stuffing.",
        "remediation": "Place RDP behind a VPN, Remote Desktop Gateway, and enforce MFA + NLA."
    },
    5432: {
        "severity": "HIGH",
        "title": "Publicly Exposed PostgreSQL Database",
        "desc": "PostgreSQL database port open to incoming connections.",
        "remediation": "Restrict 'listen_addresses' in postgresql.conf and enforce TLS certificates."
    },
    5900: {
        "severity": "HIGH",
        "title": "Exposed VNC Remote Desktop",
        "desc": "Virtual Network Computing service exposed; often has weak authentication.",
        "remediation": "Tunnel VNC over SSH or use modern authenticated remote management."
    },
    6379: {
        "severity": "CRITICAL",
        "title": "Exposed In-Memory Redis Cache/Database",
        "desc": "Redis default installations lack authentication, enabling arbitrary code execution.",
        "remediation": "Bind to 127.0.0.1, set strong 'requirepass', and enable protected-mode."
    },
    9200: {
        "severity": "HIGH",
        "title": "Exposed Elasticsearch REST API",
        "desc": "Search cluster index data accessible without network isolation.",
        "remediation": "Enable Elastic Security (TLS & RBAC authentication), bind to internal interface."
    },
    27017: {
        "severity": "CRITICAL",
        "title": "Exposed MongoDB Database",
        "desc": "Document database exposed; potential unauthorized database exfiltration.",
        "remediation": "Enable authentication (auth=true) and bind to 127.0.0.1."
    },
}

logger = logging.getLogger("PortScanner")


def setup_logging(log_file: Optional[str] = None, verbose: bool = False):
    """Configure console and optional file logging."""
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    # Console Handler
    console_format = logging.Formatter("[%(levelname)s] %(message)s")
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)

    # Optional File Handler
    if log_file:
        try:
            file_format = logging.Formatter(
                "%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(file_format)
            logger.addHandler(file_handler)
            logger.debug(f"File logging active -> {log_file}")
        except Exception as e:
            logger.warning(f"Could not initialize file log '{log_file}': {e}")


def resolve_hosts(target_input: str) -> List[str]:
    """
    Resolves targets supporting:
    - Single IP: '192.168.1.1'
    - Domain Name: 'scanme.nmap.org'
    - CIDR Subnet: '192.168.1.0/29'
    - Comma-separated list: '127.0.0.1, localhost, 192.168.1.10'
    """
    hosts: List[str] = []
    tokens = [t.strip() for t in target_input.split(",") if t.strip()]

    for token in tokens:
        # Check if CIDR
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
                # Expand hosts in CIDR
                for ip in network.hosts():
                    hosts.append(str(ip))
                continue
            except ValueError:
                pass

        # Try plain IP
        try:
            ipaddress.ip_address(token)
            hosts.append(token)
            continue
        except ValueError:
            pass

        # Try hostname resolution
        try:
            resolved_ip = socket.gethostbyname(token)
            hosts.append(resolved_ip)
        except socket.gaierror as e:
            logger.warning(f"Failed to resolve host '{token}': {e}")

    # Remove duplicates while preserving order
    seen = set()
    unique_hosts = []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            unique_hosts.append(h)
    return unique_hosts


def get_service_name(port: int, proto: str = "tcp") -> str:
    """Identify service name via getservbyport with dictionary fallback."""
    try:
        return socket.getservbyport(port, proto.lower()).upper()
    except (OSError, socket.error):
        return COMMON_PORTS.get(port, "Unknown")


def inspect_ssl_tls(ip: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """
    Fetches and inspects SSL/TLS Certificate information.
    Extracts subject, issuer, validity period, days remaining, and protocol version.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                tls_version = ssock.version()

                if not cert:
                    # Self-signed or binary cert fallback
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        return {
                            "tls_version": tls_version,
                            "cipher": cipher[0] if cipher else "Unknown",
                            "note": "Peer provided certificate (self-signed or unparsed)"
                        }
                    return None

                subject_dict = dict(x[0] for x in cert.get("subject", []))
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                not_after_str = cert.get("notAfter", "")

                days_remaining = None
                if not_after_str:
                    try:
                        exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                    except Exception:
                        pass

                return {
                    "subject": subject_dict.get("commonName", subject_dict.get("organizationName", "Unknown")),
                    "issuer": issuer_dict.get("commonName", issuer_dict.get("organizationName", "Unknown")),
                    "tls_version": tls_version,
                    "cipher": cipher[0] if cipher else "Unknown",
                    "expires": not_after_str,
                    "days_remaining": days_remaining,
                    "sans": [san[1] for san in cert.get("subjectAltName", []) if san[0] == "DNS"]
                }
    except Exception:
        return None


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> Tuple[str, Optional[Dict[str, Any]]]:
    """
    Deep banner grabbing:
    1. Passive greeting (SSH, FTP, SMTP).
    2. Active protocol probes (HTTP HEAD, MySQL handshake, Redis PING).
    3. SSL/TLS inspection on HTTPS ports.
    """
    banner = ""
    ssl_info = None

    # Check for SSL/TLS if on typical SSL port
    if port in (443, 8443, 465, 993, 995):
        ssl_info = inspect_ssl_tls(ip, port, timeout=timeout)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))

            # 1. Passive receive
            try:
                data = s.recv(1024)
                if data:
                    banner = data.decode("utf-8", errors="ignore").strip()
            except socket.timeout:
                pass

            # 2. Active probe heuristics
            if not banner:
                if port in (80, 8080, 8000, 8443):
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\nUser-Agent: SecurityScanner/1.0\r\n\r\n")
                elif port == 6379:
                    s.sendall(b"PING\r\n")
                elif port in (21, 25, 110):
                    s.sendall(b"HELP\r\n")
                else:
                    s.sendall(b"\r\n")

                try:
                    data = s.recv(1024)
                    if data:
                        banner = data.decode("utf-8", errors="ignore").strip()
                except socket.timeout:
                    pass
    except Exception:
        pass

    if banner:
        first_line = banner.splitlines()[0].strip()
        cleaned = "".join(c for c in first_line if c.isprintable())
        clean_banner = cleaned[:80] if len(cleaned) > 80 else cleaned
    else:
        clean_banner = "N/A"

    return clean_banner, ssl_info


def scan_single_tcp_port(
    ip: str, port: int, timeout: float = 1.0, detect_banner: bool = True
) -> Dict[str, Any]:
    """Scans a single TCP port using standard sockets."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        if result == 0:
            service = get_service_name(port, proto="tcp")
            banner, ssl_info = grab_banner(ip, port, timeout) if detect_banner else ("N/A", None)
            logger.debug(f"Port {port:5d}/tcp is OPEN ({service})")
            return {
                "port": port,
                "protocol": "TCP",
                "state": "OPEN",
                "service": service,
                "banner": banner,
                "ssl_info": ssl_info
            }
        else:
            return {
                "port": port,
                "protocol": "TCP",
                "state": "CLOSED",
                "service": get_service_name(port, proto="tcp"),
                "banner": "N/A",
                "ssl_info": None
            }


def scan_single_udp_port(
    ip: str, port: int, timeout: float = 1.5
) -> Dict[str, Any]:
    """
    Scans a UDP port with protocol-tailored payloads (DNS, NTP, SNMP)
    or empty datagram, checking for response.
    """
    service = get_service_name(port, proto="udp")
    probe = b""

    if port == 53:
        # DNS Transaction ID + standard flags + query for '.' root
        probe = b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"
    elif port == 123:
        # NTP v3 client request packet
        probe = b"\x1b" + 47 * b"\0"
    elif port == 161:
        # SNMP v1 GetNextRequest for public
        probe = b"\x30\x26\x02\x01\x00\x04\x06public\xa1\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    else:
        probe = b"\x00" * 4

    banner = "N/A"
    state = "OPEN|FILTERED"

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(probe, (ip, port))
            data, _ = s.recvfrom(1024)
            if data:
                state = "OPEN"
                banner = f"Received {len(data)} bytes UDP response"
    except socket.timeout:
        state = "OPEN|FILTERED"
    except Exception:
        state = "CLOSED"

    return {
        "port": port,
        "protocol": "UDP",
        "state": state,
        "service": service,
        "banner": banner,
        "ssl_info": None
    }


# ==============================================================================
# AsyncIO Engine
# ==============================================================================

async def async_scan_tcp_port(
    ip: str,
    port: int,
    semaphore: asyncio.Semaphore,
    timeout: float = 1.0,
    detect_banner: bool = True
) -> Dict[str, Any]:
    """Asynchronous TCP port scan using asyncio.open_connection."""
    async with semaphore:
        service = get_service_name(port, proto="tcp")
        try:
            connect_task = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(connect_task, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            # Open! Grab banner in thread pool to allow synchronous SSL/probes
            banner, ssl_info = ("N/A", None)
            if detect_banner:
                banner, ssl_info = await asyncio.to_thread(grab_banner, ip, port, timeout)

            logger.debug(f"[Async] Port {port:5d}/tcp is OPEN ({service})")
            return {
                "port": port,
                "protocol": "TCP",
                "state": "OPEN",
                "service": service,
                "banner": banner,
                "ssl_info": ssl_info
            }
        except (asyncio.TimeoutError, OSError):
            return {
                "port": port,
                "protocol": "TCP",
                "state": "CLOSED",
                "service": service,
                "banner": "N/A",
                "ssl_info": None
            }


async def run_async_scanner(
    target_ip: str,
    ports: List[int],
    concurrency: int = 200,
    timeout: float = 1.0,
    detect_banner: bool = True,
    progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None
) -> List[Dict[str, Any]]:
    """Runs high-performance async scan over all ports."""
    semaphore = asyncio.Semaphore(concurrency)
    results = []

    async def worker(p: int):
        res = await async_scan_tcp_port(
            target_ip, p, semaphore=semaphore, timeout=timeout, detect_banner=detect_banner
        )
        if progress_callback:
            progress_callback(res)
        return res

    tasks = [worker(p) for p in ports]
    results = await asyncio.gather(*tasks)
    return sorted(list(results), key=lambda x: x["port"])


# ==============================================================================
# Threaded Engine (ThreadPoolExecutor)
# ==============================================================================

class LiveProgressTracker:
    """Thread-safe terminal progress bar."""

    def __init__(self, total: int, quiet: bool = False):
        self.total = total
        self.completed = 0
        self.open_count = 0
        self.quiet = quiet
        self.lock = threading.Lock()

    def update(self, is_open: bool):
        if self.quiet:
            return
        with self.lock:
            self.completed += 1
            if is_open:
                self.open_count += 1
            percent = (self.completed / self.total) * 100 if self.total else 0
            bar_len = 25
            filled = int(bar_len * self.completed // self.total) if self.total else 0
            bar = "=" * filled + "-" * (bar_len - filled)
            sys.stdout.write(
                f"\r[*] Progress: [{bar}] {percent:5.1f}% ({self.completed}/{self.total}) | Open: {self.open_count}"
            )
            sys.stdout.flush()

    def finish(self):
        if not self.quiet and self.total > 0:
            sys.stdout.write("\n")
            sys.stdout.flush()


def run_threaded_scanner(
    target_ip: str,
    ports: List[int],
    threads: int = 50,
    timeout: float = 1.0,
    detect_banner: bool = True,
    scan_udp: bool = False,
    quiet: bool = False,
    show_live_status: bool = False,
    progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None
) -> List[Dict[str, Any]]:
    """Concurrent worker pool scanner."""
    progress = LiveProgressTracker(len(ports), quiet=quiet or show_live_status)
    all_results: List[Dict[str, Any]] = []

    def task(p: int):
        if scan_udp:
            res = scan_single_udp_port(target_ip, p, timeout=timeout)
        else:
            res = scan_single_tcp_port(target_ip, p, timeout=timeout, detect_banner=detect_banner)

        progress.update(is_open=(res["state"] == "OPEN"))
        if show_live_status:
            print(f"Port {res['port']:5d}/{res['protocol'].lower()} : {res['state']}")
        if progress_callback:
            progress_callback(res)
        return res

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=threads, thread_name_prefix="ScannerPool"
    ) as executor:
        futures = {executor.submit(task, p): p for p in ports}
        try:
            for fut in concurrent.futures.as_completed(futures):
                all_results.append(fut.result())
        except KeyboardInterrupt:
            logger.warning("\n[!] Scan interrupted by user. Halting worker pool...")
            executor.shutdown(wait=False, cancel_futures=True)
            raise

    progress.finish()
    all_results.sort(key=lambda x: (x["port"], x["protocol"]))
    return all_results


# ==============================================================================
# Security Scorecard & Risk Analysis
# ==============================================================================

def calculate_security_scorecard(open_ports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evaluates discovered open ports against the defensive risk database.
    Calculates numerical score (0-100) and letter grade (A+ through F).
    """
    score = 100
    findings: List[Dict[str, Any]] = []

    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0

    for port_info in open_ports:
        port = port_info["port"]
        if port in SERVICE_RISK_MAP:
            risk = SERVICE_RISK_MAP[port]
            severity = risk["severity"]

            if severity == "CRITICAL":
                score -= 30
                critical_count += 1
            elif severity == "HIGH":
                score -= 15
                high_count += 1
            elif severity == "MEDIUM":
                score -= 8
                medium_count += 1
            elif severity == "LOW":
                score -= 3
                low_count += 1

            findings.append({
                "port": port,
                "protocol": port_info["protocol"],
                "service": port_info["service"],
                "severity": severity,
                "title": risk["title"],
                "description": risk["desc"],
                "remediation": risk["remediation"]
            })

    # Clamp score to 0..100
    score = max(0, min(100, score))

    # Grade scale
    if score >= 97:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    # Overall summary text
    if grade in ("A+", "A"):
        status_label = "EXCELLENT"
        color = "#10B981"  # Emerald
    elif grade == "B":
        status_label = "GOOD"
        color = "#3B82F6"  # Blue
    elif grade == "C":
        status_label = "MODERATE RISK"
        color = "#F59E0B"  # Amber
    elif grade == "D":
        status_label = "HIGH RISK"
        color = "#EF4444"  # Red
    else:
        status_label = "CRITICAL RISK"
        color = "#DC2626"  # Dark Red

    return {
        "score": score,
        "grade": grade,
        "status_label": status_label,
        "color": color,
        "findings": findings,
        "counts": {
            "critical": critical_count,
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "total_issues": len(findings)
        }
    }


# ==============================================================================
# HTML Visual Report Generator
# ==============================================================================

def generate_html_report(filepath: str, scan_data: Dict[str, Any]):
    """Generates a standalone, dark-themed, cyber security dashboard HTML report."""
    meta = scan_data["metadata"]
    scorecard = scan_data["scorecard"]
    results = scan_data["results"]

    # Table rows
    table_rows_html = ""
    for r in results:
        port = r["port"]
        proto = r["protocol"]
        state = r["state"]
        service = r["service"]
        banner = r["banner"]
        ssl_info = r.get("ssl_info")

        ssl_badge = ""
        if ssl_info:
            ssl_badge = f"""<br><span class="badge badge-ssl" title="TLS {ssl_info.get('tls_version')} | {ssl_info.get('cipher')}">
                🔒 TLS: {ssl_info.get('subject')} ({ssl_info.get('days_remaining')}d left)
            </span>"""

        risk_badge = ""
        if port in SERVICE_RISK_MAP:
            sev = SERVICE_RISK_MAP[port]["severity"]
            risk_badge = f'<span class="badge badge-{sev.lower()}">{sev}</span>'

        table_rows_html += f"""
        <tr>
            <td class="mono font-bold text-accent">{port}/{proto.lower()}</td>
            <td><span class="status-pill status-open">{state}</span></td>
            <td><strong>{service}</strong> {risk_badge}</td>
            <td class="mono text-muted text-sm">{banner} {ssl_badge}</td>
        </tr>
        """

    # Findings cards
    findings_html = ""
    if not scorecard["findings"]:
        findings_html = """
        <div class="empty-state">
            <span class="icon">🛡️</span>
            <h3>No Critical Security Misconfigurations Detected!</h3>
            <p>None of the scanned ports matched known vulnerable, legacy, or unencrypted cleartext profiles.</p>
        </div>
        """
    else:
        for f in scorecard["findings"]:
            findings_html += f"""
            <div class="finding-card card-{f['severity'].lower()}">
                <div class="finding-header">
                    <span class="badge badge-{f['severity'].lower()}">{f['severity']}</span>
                    <h4>Port {f['port']}: {f['title']}</h4>
                </div>
                <p class="finding-desc">{f['description']}</p>
                <div class="finding-remediation">
                    <strong>Remediation:</strong> {f['remediation']}
                </div>
            </div>
            """

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - {meta['target']}</title>
    <style>
        :root {{
            --bg-base: #0B0F19;
            --bg-card: #111827;
            --bg-hover: #1F2937;
            --border: #374151;
            --text-main: #F3F4F6;
            --text-muted: #9CA3AF;
            --accent: #00F0FF;
            --accent-glow: rgba(0, 240, 255, 0.2);
            --green: #10B981;
            --amber: #F59E0B;
            --red: #EF4444;
            --critical: #DC2626;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            background-color: var(--bg-base);
            color: var(--text-main);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Inter", sans-serif;
            padding: 30px 20px;
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        .header-title h1 {{ font-size: 26px; color: var(--accent); }}
        .header-title p {{ color: var(--text-muted); font-size: 14px; margin-top: 4px; }}
        .mono {{ font-family: "JetBrains Mono", Consolas, Courier, monospace; }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.4);
        }}
        .card-stat h3 {{ font-size: 13px; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px; }}
        .card-stat .val {{ font-size: 32px; font-weight: bold; color: var(--text-main); }}
        .score-circle {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 70px;
            height: 70px;
            border-radius: 50%;
            border: 4px solid {scorecard['color']};
            color: {scorecard['color']};
            font-size: 30px;
            font-weight: 800;
            box-shadow: 0 0 20px {scorecard['color']}44;
        }}
        .scorecard-banner {{
            display: flex;
            align-items: center;
            gap: 20px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 14px 18px;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }}
        th {{
            background: #162032;
            color: var(--text-muted);
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        tr:hover {{ background: var(--bg-hover); }}
        .status-pill {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 9999px;
            font-size: 11px;
            font-weight: 700;
        }}
        .status-open {{ background: rgba(16, 185, 129, 0.2); color: var(--green); border: 1px solid var(--green); }}
        .badge {{
            display: inline-block;
            font-size: 10px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 4px;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: var(--critical); color: #fff; }}
        .badge-high {{ background: var(--red); color: #fff; }}
        .badge-medium {{ background: var(--amber); color: #000; }}
        .badge-low {{ background: var(--border); color: var(--text-main); }}
        .badge-ssl {{ background: rgba(0, 240, 255, 0.15); color: var(--accent); border: 1px solid var(--accent); }}
        .text-accent {{ color: var(--accent); }}
        .text-muted {{ color: var(--text-muted); }}
        .text-sm {{ font-size: 13px; }}
        .font-bold {{ font-weight: bold; }}
        .finding-card {{
            background: rgba(17, 24, 39, 0.8);
            border-left: 5px solid var(--border);
            border-radius: 8px;
            padding: 18px;
            margin-bottom: 16px;
            border-top: 1px solid var(--border);
            border-right: 1px solid var(--border);
            border-bottom: 1px solid var(--border);
        }}
        .card-critical {{ border-left-color: var(--critical); }}
        .card-high {{ border-left-color: var(--red); }}
        .card-medium {{ border-left-color: var(--amber); }}
        .card-low {{ border-left-color: var(--text-muted); }}
        .finding-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
        .finding-header h4 {{ font-size: 16px; color: var(--text-main); }}
        .finding-desc {{ color: var(--text-muted); font-size: 14px; margin-bottom: 10px; }}
        .finding-remediation {{
            background: rgba(0,0,0,0.3);
            padding: 10px 14px;
            border-radius: 6px;
            font-size: 13px;
            color: #D1D5DB;
        }}
        .empty-state {{ text-align: center; padding: 40px; color: var(--text-muted); }}
        .empty-state .icon {{ font-size: 40px; margin-bottom: 10px; display: block; }}
        .footer {{ text-align: center; color: var(--text-muted); font-size: 12px; margin-top: 50px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="header-title">
                <h1>⚡ Network Security Audit Report</h1>
                <p>Target: <strong class="text-accent mono">{meta['target']}</strong> ({meta['ip']}) | Generated: {meta['end_time']}</p>
            </div>
            <div>
                <span class="badge badge-ssl mono">Engine: {meta.get('engine', 'AsyncIO')}</span>
            </div>
        </div>

        <div class="grid">
            <div class="card card-stat">
                <div class="scorecard-banner">
                    <div class="score-circle">{scorecard['grade']}</div>
                    <div>
                        <h3>Security Posture</h3>
                        <div class="val" style="color: {scorecard['color']}">{scorecard['status_label']}</div>
                        <p class="text-sm text-muted">Score: {scorecard['score']}/100</p>
                    </div>
                </div>
            </div>
            <div class="card card-stat">
                <h3>Open Ports</h3>
                <div class="val text-accent">{meta['open_count']}</div>
                <p class="text-sm text-muted">Scanned: {meta['ports_scanned']} ports</p>
            </div>
            <div class="card card-stat">
                <h3>Security Findings</h3>
                <div class="val" style="color: {'#EF4444' if scorecard['counts']['total_issues'] > 0 else '#10B981'}">
                    {scorecard['counts']['total_issues']}
                </div>
                <p class="text-sm text-muted">Critical: {scorecard['counts']['critical']} | High: {scorecard['counts']['high']}</p>
            </div>
            <div class="card card-stat">
                <h3>Scan Duration</h3>
                <div class="val">{meta['duration_seconds']:.2f}s</div>
                <p class="text-sm text-muted">Speed: {meta.get('throughput', 0):.1f} ports/sec</p>
            </div>
        </div>

        <div class="card" style="margin-bottom: 30px;">
            <h2 style="font-size: 18px; margin-bottom: 15px;">🛡️ Identified Security Exposure & Remediation</h2>
            {findings_html}
        </div>

        <div class="card">
            <h2 style="font-size: 18px; margin-bottom: 15px;">📡 Discovered Network Services</h2>
            <table>
                <thead>
                    <tr>
                        <th>Port / Proto</th>
                        <th>State</th>
                        <th>Service Identification</th>
                        <th>Service Banner / SSL Details</th>
                    </tr>
                </thead>
                <tbody>
                    {table_rows_html if table_rows_html else '<tr><td colspan="4" style="text-align:center; padding:30px; color:var(--text-muted)">No open ports discovered.</td></tr>'}
                </tbody>
            </table>
        </div>

        <div class="footer">
            Generated autonomously by Python Port Scanner & Security Audit Suite.
        </div>
    </div>
</body>
</html>
"""
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
        logger.info(f"[+] Interactive HTML report saved to: {filepath}")
    except Exception as e:
        logger.error(f"[!] Failed to write HTML report: {e}")


# ==============================================================================
# CLI Exporters & Helpers
# ==============================================================================

def parse_ports(port_arg: Optional[str], use_common: bool) -> List[int]:
    """Parse port strings (e.g. '80', '1-1024', '22,80,443') or common preset."""
    port_set: Set[int] = set()

    if use_common:
        port_set.update(COMMON_PORTS.keys())

    if port_arg:
        tokens = port_arg.split(",")
        for token in tokens:
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                parts = token.split("-")
                if len(parts) != 2:
                    raise ValueError(f"Invalid port range syntax: '{token}'")
                start = int(parts[0])
                end = int(parts[1])
                if start < 1 or end > 65535 or start > end:
                    raise ValueError(f"Port range must be within 1-65535 and start <= end: '{token}'")
                port_set.update(range(start, end + 1))
            else:
                port = int(token)
                if port < 1 or port > 65535:
                    raise ValueError(f"Port number out of bounds (1-65535): {port}")
                port_set.add(port)

    if not port_set:
        raise ValueError("No ports specified. Use -p/--ports or --common.")

    return sorted(list(port_set))


def export_json(filepath: str, data: dict):
    """Export scan results and metadata to JSON."""
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
        logger.info(f"[+] Scan results exported to JSON: {filepath}")
    except Exception as e:
        logger.error(f"[!] Failed to export JSON to '{filepath}': {e}")


def export_csv(filepath: str, results: List[dict]):
    """Export scan results to CSV."""
    try:
        fieldnames = ["port", "protocol", "state", "service", "banner"]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                writer.writerow({
                    "port": r["port"],
                    "protocol": r.get("protocol", "TCP"),
                    "state": r["state"],
                    "service": r["service"],
                    "banner": r["banner"]
                })
        logger.info(f"[+] Scan results exported to CSV: {filepath}")
    except Exception as e:
        logger.error(f"[!] Failed to export CSV to '{filepath}': {e}")


def print_summary(
    target: str,
    ip: str,
    ports_count: int,
    open_count: int,
    closed_count: int,
    duration: float,
    start_time: datetime,
    end_time: datetime,
    scorecard: Dict[str, Any]
):
    """Display comprehensive scan summary statistics."""
    throughput = ports_count / duration if duration > 0 else 0
    print("\n" + "=" * 75)
    print("                      CYBER SECURITY SCAN & AUDIT REPORT")
    print("=" * 75)
    print(f" Target Hostname       : {target}")
    print(f" Target IP             : {ip}")
    print(f" Security Posture      : Grade {scorecard['grade']} ({scorecard['status_label']}) - {scorecard['score']}/100")
    print(f" Identified Exposures  : {scorecard['counts']['total_issues']} issues (Critical: {scorecard['counts']['critical']}, High: {scorecard['counts']['high']})")
    print(f" Total Duration        : {duration:.2f} seconds ({throughput:.1f} ports/sec)")
    print(f" Ports Scanned         : {ports_count}")
    print(f" Open Ports Discovered : {open_count}")
    print(f" Closed / Filtered     : {closed_count}")
    print("=" * 75)


# ==============================================================================
# Interactive Wizard
# ==============================================================================

def run_interactive_wizard():
    """Interactive wizard menu covering all features."""
    print("=" * 75)
    print("          NEXT-GEN PYTHON PORT SCANNER & DEFENSIVE AUDIT SUITE")
    print("=" * 75)

    target_input = input("Enter target IP, hostname, or CIDR (e.g. 127.0.0.1 or 192.168.1.0/29): ").strip()
    if not target_input:
        print("[!] Target cannot be empty.")
        return

    hosts = resolve_hosts(target_input)
    if not hosts:
        print("[!] No reachable or resolvable targets found.")
        return

    print(f"[*] Resolved {len(hosts)} target host(s): {', '.join(hosts[:5])}{'...' if len(hosts) > 5 else ''}")

    print("\nSelect port mode:")
    print("  [1] Common Ports Preset (top ~38 standard ports)")
    print("  [2] Port Range (e.g. 1-1024)")
    print("  [3] Custom List (e.g. 21,22,80,443,3306,8080)")
    p_choice = input("Enter choice (1/2/3) [default: 1]: ").strip() or "1"

    if p_choice == "1":
        ports = sorted(list(COMMON_PORTS.keys()))
    elif p_choice == "2":
        try:
            sp = int(input("Start port (1-65535): ").strip())
            ep = int(input("End port (1-65535): ").strip())
            ports = list(range(sp, ep + 1))
        except ValueError:
            print("[!] Invalid port number.")
            return
    elif p_choice == "3":
        c_in = input("Enter ports: ").strip()
        ports = parse_ports(c_in, use_common=False)
    else:
        ports = sorted(list(COMMON_PORTS.keys()))

    print("\nSelect scanning engine:")
    print("  [1] AsyncIO Engine (Ultra High Performance)")
    print("  [2] Multi-Threaded Engine (ThreadPoolExecutor)")
    print("  [3] UDP Scan (DNS, NTP, SNMP, etc.)")
    e_choice = input("Enter choice (1/2/3) [default: 1]: ").strip() or "1"

    engine = "async" if e_choice == "1" else ("udp" if e_choice == "3" else "threads")

    html_file = input("Generate HTML report? Enter path or leave empty (e.g. report.html): ").strip() or None
    json_file = input("Export JSON report? Enter path or leave empty (e.g. scan.json): ").strip() or None
    csv_file = input("Export CSV report? Enter path or leave empty (e.g. scan.csv): ").strip() or None

    for target_ip in hosts:
        print(f"\n[*] Scanning target: {target_ip} ({len(ports)} ports, Engine: {engine.upper()})...")
        start_time = time.time()
        start_dt = datetime.now()

        if engine == "async":
            raw_results = asyncio.run(run_async_scanner(target_ip, ports, concurrency=100, timeout=1.0, detect_banner=True))
        elif engine == "udp":
            raw_results = run_threaded_scanner(target_ip, ports, threads=20, timeout=1.5, scan_udp=True)
        else:
            raw_results = run_threaded_scanner(target_ip, ports, threads=50, timeout=1.0, detect_banner=True)

        end_time = time.time()
        end_dt = datetime.now()
        duration = end_time - start_time

        open_results = [r for r in raw_results if r["state"] == "OPEN"]
        scorecard = calculate_security_scorecard(open_results)

        # Print table
        print("\n" + "-" * 75)
        print(f"{'PORT':<10} {'STATE':<10} {'SERVICE':<18} {'BANNER / INFO':<35}")
        print("-" * 75)
        for r in open_results:
            ssl_extra = f" [TLS: {r['ssl_info']['subject']}]" if r.get("ssl_info") else ""
            print(f"{str(r['port']) + '/' + r['protocol'].lower():<10} {r['state']:<10} {r['service']:<18} {(r['banner'] + ssl_extra)[:35]}")
        print("-" * 75)

        print_summary(target_input, target_ip, len(raw_results), len(open_results), len(raw_results) - len(open_results), duration, start_dt, end_dt, scorecard)

        payload = {
            "metadata": {
                "scanner": "Next-Gen Python Port Scanner",
                "target": target_input,
                "ip": target_ip,
                "engine": engine.upper(),
                "start_time": start_dt.isoformat(),
                "end_time": end_dt.isoformat(),
                "duration_seconds": round(duration, 3),
                "ports_scanned": len(raw_results),
                "open_count": len(open_results),
                "throughput": len(raw_results) / duration if duration > 0 else 0
            },
            "scorecard": scorecard,
            "results": open_results
        }

        if html_file:
            generate_html_report(html_file, payload)
        if json_file:
            export_json(json_file, payload)
        if csv_file:
            export_csv(csv_file, open_results)


# ==============================================================================
# CLI Entry Point
# ==============================================================================

def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Next-Gen Python Port Scanner & Security Audit Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py -t 127.0.0.1 --common --engine async --html report.html
  python port_scanner.py -t 192.168.1.0/29 -p 22,80,443,3306 --threads 100
  python port_scanner.py -t scanme.nmap.org -p 1-1000 -oJ results.json -oC results.csv
  python port_scanner.py -t 127.0.0.1 -p 53,123,161 --udp
  python port_scanner.py -i
        """
    )
    parser.add_argument("-t", "--target", type=str, help="Target IP, hostname, or CIDR (e.g. 127.0.0.1, scanme.nmap.org, 192.168.1.0/28)")
    parser.add_argument("-p", "--ports", type=str, default="", help="Port range or list (e.g. '80', '1-1024', '22,80,443')")
    parser.add_argument("--common", action="store_true", help="Include preset of ~38 well-known network service ports")
    parser.add_argument("--engine", choices=["async", "threads"], default="async", help="Scanning engine: 'async' (asyncio) or 'threads' (ThreadPoolExecutor)")
    parser.add_argument("--udp", action="store_true", help="Perform UDP scanning on specified ports")
    parser.add_argument("--threads", type=int, default=50, help="Worker threads/concurrency (default: 50)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing probe")
    parser.add_argument("--html", type=str, help="Path to generate standalone dark-mode HTML report (e.g. report.html)")
    parser.add_argument("-oJ", "--json", dest="json_file", type=str, help="Export results to JSON file")
    parser.add_argument("-oC", "--csv", dest="csv_file", type=str, help="Export results to CSV file")
    parser.add_argument("--log-file", type=str, help="Log to file (e.g. scanner.log)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logs")
    parser.add_argument("--show-all", action="store_true", help="Display closed ports in table")
    parser.add_argument("-i", "--interactive", action="store_true", help="Launch interactive wizard")
    return parser


def main():
    parser = build_arg_parser()
    if len(sys.argv) == 1 or "-i" in sys.argv or "--interactive" in sys.argv:
        run_interactive_wizard()
        return

    args = parser.parse_args()

    if not args.target:
        logger.error("[!] Error: -t/--target is required in CLI mode.")
        parser.print_help()
        sys.exit(1)

    setup_logging(log_file=args.log_file, verbose=args.verbose)

    try:
        ports = parse_ports(args.ports, args.common)
    except ValueError as e:
        logger.error(f"[!] Error: {e}")
        sys.exit(1)

    targets = resolve_hosts(args.target)
    if not targets:
        logger.error(f"[!] No valid hosts resolved for '{args.target}'")
        sys.exit(1)

    logger.info(f"[*] Starting scan against {len(targets)} host(s) | {len(ports)} ports | Engine: {args.engine.upper()}")

    for target_ip in targets:
        start_dt = datetime.now()
        start_time = time.time()

        if args.udp:
            raw_results = run_threaded_scanner(
                target_ip, ports, threads=min(args.threads, 50), timeout=max(0.2, args.timeout), scan_udp=True, quiet=args.verbose
            )
        elif args.engine == "async":
            raw_results = asyncio.run(
                run_async_scanner(
                    target_ip, ports, concurrency=min(max(1, args.threads), 500), timeout=max(0.1, args.timeout), detect_banner=not args.no_banner
                )
            )
        else:
            raw_results = run_threaded_scanner(
                target_ip, ports, threads=min(max(1, args.threads), 500), timeout=max(0.1, args.timeout), detect_banner=not args.no_banner, quiet=args.verbose
            )

        duration = time.time() - start_time
        end_dt = datetime.now()

        open_results = [r for r in raw_results if r["state"] == "OPEN"]
        closed_count = len(raw_results) - len(open_results)
        scorecard = calculate_security_scorecard(open_results)

        # Print results table
        print("\n" + "-" * 75)
        print(f"{'PORT':<10} {'STATE':<10} {'SERVICE':<18} {'BANNER / TLS INFO':<35}")
        print("-" * 75)
        display_list = raw_results if args.show_all else open_results
        if not display_list:
            print("No open ports discovered in the selected range.")
        else:
            for r in display_list:
                ssl_extra = f" [TLS: {r['ssl_info']['subject']}]" if r.get("ssl_info") else ""
                print(f"{str(r['port']) + '/' + r['protocol'].lower():<10} {r['state']:<10} {r['service']:<18} {(r['banner'] + ssl_extra)[:35]}")
        print("-" * 75)

        print_summary(
            args.target, target_ip, len(raw_results), len(open_results), closed_count, duration, start_dt, end_dt, scorecard
        )

        payload = {
            "metadata": {
                "scanner": "Next-Gen Python Port Scanner",
                "target": args.target,
                "ip": target_ip,
                "engine": args.engine.upper(),
                "start_time": start_dt.isoformat(),
                "end_time": end_dt.isoformat(),
                "duration_seconds": round(duration, 3),
                "ports_scanned": len(raw_results),
                "open_count": len(open_results),
                "closed_count": closed_count,
                "throughput": len(raw_results) / duration if duration > 0 else 0
            },
            "scorecard": scorecard,
            "results": [r for r in raw_results if (args.show_all or r["state"] == "OPEN")]
        }

        if args.html:
            generate_html_report(args.html, payload)
        if args.json_file:
            export_json(args.json_file, payload)
        if args.csv_file:
            export_csv(args.csv_file, [r for r in raw_results if (args.show_all or r["state"] == "OPEN")])


if __name__ == "__main__":
    main()
