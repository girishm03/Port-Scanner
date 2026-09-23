#!/usr/bin/env python3
"""
Cyber Security Port Scanner - Web Server & Real-Time API
=========================================================
Lightweight, zero-dependency Python HTTP server that:
- Serves the Cyber Security Web Dashboard (web/index.html, style.css, app.js)
- Provides REST API endpoints for scanning jobs
- Streams live scan events (Server-Sent Events / SSE) for real-time UI updates
- Enables direct downloads of JSON, CSV, and HTML reports
"""

import argparse
import asyncio
from http.server import HTTPServer, SimpleHTTPRequestHandler
import json
import mimetypes
import os
import queue
import socket
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

# Import core scanner
import port_scanner

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

# In-memory scan manager
active_scans = {}
scan_event_queues = {}


class ScannerRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # 1. API: Server-Sent Events stream for live progress
        if path.startswith("/api/scan/") and path.endswith("/stream"):
            scan_id = path.split("/")[3]
            self.handle_sse_stream(scan_id)
            return

        # 2. API: Get scan results
        if path.startswith("/api/scan/") and path.endswith("/results"):
            scan_id = path.split("/")[3]
            self.handle_get_results(scan_id)
            return

        # 3. API: Export downloads (HTML, JSON, CSV)
        if path.startswith("/api/scan/") and ("/export/" in path):
            parts = path.split("/")
            scan_id = parts[3]
            export_type = parts[5]  # html, json, csv
            self.handle_export_download(scan_id, export_type)
            return

        # 4. Safe Static Files Serving (avoids Windows os.fstat WinError 87)
        clean_path = path.lstrip("/")
        if not clean_path or clean_path.endswith("/"):
            clean_path = "index.html"

        file_path = os.path.abspath(os.path.join(WEB_DIR, clean_path))
        if not file_path.startswith(WEB_DIR) or not os.path.isfile(file_path):
            self.send_error(404, "File Not Found")
            return

        content_type, _ = mimetypes.guess_type(file_path)
        if not content_type:
            content_type = "application/octet-stream"
        if file_path.endswith(".css"):
            content_type = "text/css; charset=utf-8"
        elif file_path.endswith(".js"):
            content_type = "application/javascript; charset=utf-8"
        elif file_path.endswith(".html"):
            content_type = "text/html; charset=utf-8"

        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {e}")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # 1. API: Start new scan
        if path == "/api/scan/start":
            self.handle_start_scan()
            return

        # 2. API: Stop ongoing scan
        if path.startswith("/api/scan/") and path.endswith("/stop"):
            scan_id = path.split("/")[3]
            self.handle_stop_scan(scan_id)
            return

        self.send_error(404, "Endpoint not found")

    def handle_start_scan(self):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            data = json.loads(body)

            target = data.get("target", "127.0.0.1").strip()
            port_input = data.get("ports", "").strip()
            use_common = data.get("use_common", False)
            engine = data.get("engine", "async")  # 'async', 'threads', 'udp'
            threads = int(data.get("threads", 50))
            timeout = float(data.get("timeout", 1.0))
            detect_banner = data.get("detect_banner", True)

            # Parse ports
            ports = port_scanner.parse_ports(port_input, use_common)
            hosts = port_scanner.resolve_hosts(target)

            if not hosts:
                self.send_json_response(400, {"error": f"Failed to resolve target: {target}"})
                return

            scan_id = f"scan_{int(time.time() * 1000)}"
            q = queue.Queue()
            scan_event_queues[scan_id] = q

            active_scans[scan_id] = {
                "id": scan_id,
                "target": target,
                "hosts": hosts,
                "ports": ports,
                "engine": engine,
                "threads": threads,
                "timeout": timeout,
                "detect_banner": detect_banner,
                "status": "running",
                "progress": 0,
                "open_count": 0,
                "results": [],
                "scorecard": None,
                "start_time": time.time(),
                "duration": 0
            }

            # Launch background scanning thread
            t = threading.Thread(target=run_scan_job, args=(scan_id,), daemon=True)
            t.start()

            self.send_json_response(200, {
                "scan_id": scan_id,
                "target": target,
                "hosts_count": len(hosts),
                "ports_count": len(ports)
            })

        except Exception as e:
            self.send_json_response(400, {"error": str(e)})

    def handle_sse_stream(self, scan_id: str):
        if scan_id not in scan_event_queues:
            self.send_error(404, "Scan ID not found")
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        q = scan_event_queues[scan_id]

        try:
            while True:
                try:
                    event = q.get(timeout=2.0)
                    msg = f"data: {json.dumps(event)}\n\n"
                    self.wfile.write(msg.encode("utf-8"))
                    self.wfile.flush()

                    if event.get("type") in ("complete", "error", "cancelled"):
                        break
                except queue.Empty:
                    # Keep-alive heartbeat
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def handle_get_results(self, scan_id: str):
        if scan_id not in active_scans:
            self.send_json_response(404, {"error": "Scan not found"})
            return
        self.send_json_response(200, active_scans[scan_id])

    def handle_stop_scan(self, scan_id: str):
        if scan_id in active_scans:
            active_scans[scan_id]["status"] = "cancelled"
            if scan_id in scan_event_queues:
                scan_event_queues[scan_id].put({"type": "cancelled", "message": "Scan aborted by user"})
            self.send_json_response(200, {"status": "cancelled"})
        else:
            self.send_json_response(404, {"error": "Scan not found"})

    def handle_export_download(self, scan_id: str, export_type: str):
        if scan_id not in active_scans:
            self.send_error(404, "Scan not found")
            return

        scan = active_scans[scan_id]

        if export_type == "json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", f'attachment; filename="{scan_id}.json"')
            self.end_headers()
            self.wfile.write(json.dumps(scan, indent=4).encode("utf-8"))

        elif export_type == "csv":
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", f'attachment; filename="{scan_id}.csv"')
            self.end_headers()

            lines = ["port,protocol,state,service,banner\n"]
            for r in scan["results"]:
                lines.append(f"{r['port']},{r.get('protocol', 'TCP')},{r['state']},{r['service']},\"{r['banner']}\"\n")
            self.wfile.write("".join(lines).encode("utf-8"))

        elif export_type == "html":
            temp_file = os.path.join(WEB_DIR, f"{scan_id}.html")
            payload = {
                "metadata": {
                    "scanner": "Next-Gen Python Port Scanner",
                    "target": scan["target"],
                    "ip": ", ".join(scan["hosts"]),
                    "engine": scan["engine"].upper(),
                    "start_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(scan["start_time"])),
                    "end_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "duration_seconds": scan["duration"],
                    "ports_scanned": len(scan["ports"]) * len(scan["hosts"]),
                    "open_count": scan["open_count"],
                    "throughput": (len(scan["ports"]) * len(scan["hosts"])) / scan["duration"] if scan["duration"] > 0 else 0
                },
                "scorecard": scan["scorecard"] or {"grade": "N/A", "status_label": "N/A", "score": 100, "color": "#10B981", "findings": [], "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total_issues": 0}},
                "results": scan["results"]
            }
            port_scanner.generate_html_report(temp_file, payload)

            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Disposition", f'attachment; filename="{scan_id}.html"')
            self.end_headers()
            with open(temp_file, "rb") as f:
                self.wfile.write(f.read())
            try:
                os.remove(temp_file)
            except OSError:
                pass
        else:
            self.send_error(400, "Invalid export format")

    def send_json_response(self, code: int, payload: dict):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))


def run_scan_job(scan_id: str):
    """Background worker that executes the scan and pushes updates to the SSE queue."""
    scan = active_scans[scan_id]
    q = scan_event_queues[scan_id]

    all_ports = scan["ports"]
    hosts = scan["hosts"]
    engine = scan["engine"]
    timeout = scan["timeout"]
    detect_banner = scan["detect_banner"]
    threads = scan["threads"]

    total_checks = len(hosts) * len(all_ports)
    completed = 0
    all_discovered = []

    def on_port_scanned(port_info: dict, host_ip: str):
        nonlocal completed
        completed += 1
        port_info_copy = dict(port_info)
        port_info_copy["host"] = host_ip

        if port_info["state"] == "OPEN":
            all_discovered.append(port_info_copy)

        pct = (completed / total_checks) * 100 if total_checks else 100

        q.put({
            "type": "progress",
            "completed": completed,
            "total": total_checks,
            "percent": round(pct, 1),
            "port_result": port_info_copy if port_info["state"] == "OPEN" else None,
            "open_count": len(all_discovered)
        })

    try:
        for host in hosts:
            if scan["status"] == "cancelled":
                break

            q.put({"type": "log", "message": f"Starting scan on target host: {host}..."})

            if engine == "udp":
                port_scanner.run_threaded_scanner(
                    host, all_ports, threads=threads, timeout=timeout, scan_udp=True, quiet=True,
                    progress_callback=lambda res: on_port_scanned(res, host)
                )
            elif engine == "async":
                asyncio.run(
                    port_scanner.run_async_scanner(
                        host, all_ports, concurrency=threads, timeout=timeout, detect_banner=detect_banner,
                        progress_callback=lambda res: on_port_scanned(res, host)
                    )
                )
            else:
                port_scanner.run_threaded_scanner(
                    host, all_ports, threads=threads, timeout=timeout, detect_banner=detect_banner, quiet=True,
                    progress_callback=lambda res: on_port_scanned(res, host)
                )

        scan["duration"] = time.time() - scan["start_time"]
        scan["results"] = all_discovered
        scan["open_count"] = len(all_discovered)

        # Calculate security scorecard
        scorecard = port_scanner.calculate_security_scorecard(all_discovered)
        scan["scorecard"] = scorecard
        scan["status"] = "completed"

        q.put({
            "type": "complete",
            "results": all_discovered,
            "scorecard": scorecard,
            "duration": round(scan["duration"], 2),
            "open_count": len(all_discovered)
        })

    except Exception as e:
        scan["status"] = "error"
        q.put({"type": "error", "message": str(e)})


def start_server(port: int = 5000):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    server = HTTPServer(("0.0.0.0", port), ScannerRequestHandler)
    print("=" * 70)
    print(f"[*] Cyber Security Port Scanner Dashboard is live!")
    print(f"[*] Local Web UI: http://localhost:{port}")
    print(f"[*] API Base URL: http://localhost:{port}/api")
    print("=" * 70)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down web server.")
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cyber Security Web Scanner Server")
    parser.add_argument("--port", type=int, default=5000, help="Web server port (default: 5000)")
    args = parser.parse_args()
    start_server(args.port)
