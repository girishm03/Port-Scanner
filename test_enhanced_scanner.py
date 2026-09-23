#!/usr/bin/env python3
"""
Automated Test Suite for Enhanced Port Scanner & Security Auditor
"""

import asyncio
import json
import os
import socket
import tempfile
import threading
import time
import unittest

import port_scanner


class MockTCPServer:
    """Mock TCP listener that optionally presents a banner."""
    def __init__(self, host="127.0.0.1", banner=b""):
        self.host = host
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, 0))
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._listen, daemon=True)
        self.thread.start()

    def _listen(self):
        self.sock.listen(5)
        self.sock.settimeout(0.5)
        while self.running:
            try:
                client, _ = self.sock.accept()
                if self.banner:
                    client.sendall(self.banner)
                time.sleep(0.1)
                client.close()
            except (socket.timeout, OSError):
                continue

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


class TestEnhancedScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_ssh = MockTCPServer(banner=b"SSH-2.0-OpenSSH_9.0\r\n")
        cls.server_silent = MockTCPServer(banner=b"")

        # Pick a closed port
        tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp.bind(("127.0.0.1", 0))
        cls.closed_port = tmp.getsockname()[1]
        tmp.close()

    @classmethod
    def tearDownClass(cls):
        cls.server_ssh.stop()
        cls.server_silent.stop()

    def test_async_scanner_detection(self):
        """Test AsyncIO scanner engine detects open ports and banner."""
        ports = [self.server_ssh.port, self.server_silent.port, self.closed_port]
        results = asyncio.run(
            port_scanner.run_async_scanner("127.0.0.1", ports, concurrency=10, timeout=0.5, detect_banner=True)
        )
        open_ports = [r["port"] for r in results if r["state"] == "OPEN"]
        self.assertIn(self.server_ssh.port, open_ports)
        self.assertIn(self.server_silent.port, open_ports)
        self.assertNotIn(self.closed_port, open_ports)

        ssh_record = next(r for r in results if r["port"] == self.server_ssh.port)
        self.assertIn("SSH-2.0-OpenSSH", ssh_record["banner"])

    def test_threaded_scanner_parity(self):
        """Verify ThreadPoolExecutor produces identical detection results."""
        ports = [self.server_ssh.port, self.closed_port]
        results = port_scanner.run_threaded_scanner("127.0.0.1", ports, threads=2, timeout=0.5, detect_banner=True, quiet=True)
        open_ports = [r["port"] for r in results if r["state"] == "OPEN"]
        self.assertIn(self.server_ssh.port, open_ports)
        self.assertNotIn(self.closed_port, open_ports)

    def test_cidr_resolution(self):
        """Test CIDR subnet parser generates multiple target IPs."""
        hosts = port_scanner.resolve_hosts("192.168.1.0/30")
        self.assertEqual(len(hosts), 2)  # .1 and .2 usable hosts
        self.assertIn("192.168.1.1", hosts)
        self.assertIn("192.168.1.2", hosts)

    def test_security_scorecard_calculation(self):
        """Test defensive risk scoring logic."""
        # Clean host (only SSH)
        clean_ports = [{"port": 22, "protocol": "TCP", "service": "SSH", "state": "OPEN"}]
        clean_card = port_scanner.calculate_security_scorecard(clean_ports)
        self.assertEqual(clean_card["grade"], "A+")
        self.assertEqual(clean_card["score"], 100)

        # Risky host with Telnet (23) and Redis (6379)
        risky_ports = [
            {"port": 23, "protocol": "TCP", "service": "TELNET", "state": "OPEN"},
            {"port": 6379, "protocol": "TCP", "service": "REDIS", "state": "OPEN"}
        ]
        risky_card = port_scanner.calculate_security_scorecard(risky_ports)
        self.assertIn(risky_card["grade"], ("F", "D"))
        self.assertEqual(risky_card["counts"]["critical"], 2)

    def test_html_report_generation(self):
        """Test that self-contained HTML report writes valid markup."""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "report.html")
            dummy_data = {
                "metadata": {
                    "target": "127.0.0.1",
                    "ip": "127.0.0.1",
                    "engine": "ASYNC",
                    "start_time": "2026-09-23 20:00:00",
                    "end_time": "2026-09-23 20:00:02",
                    "duration_seconds": 2.1,
                    "ports_scanned": 10,
                    "open_count": 1,
                    "throughput": 4.8
                },
                "scorecard": {
                    "score": 100,
                    "grade": "A+",
                    "status_label": "EXCELLENT",
                    "color": "#10B981",
                    "findings": [],
                    "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total_issues": 0}
                },
                "results": [
                    {"port": 80, "protocol": "TCP", "state": "OPEN", "service": "HTTP", "banner": "HTTP/1.1 200 OK", "ssl_info": None}
                ]
            }
            port_scanner.generate_html_report(out_file, dummy_data)
            self.assertTrue(os.path.exists(out_file))
            with open(out_file, "r", encoding="utf-8") as f:
                content = f.read()
                self.assertIn("<!DOCTYPE html>", content)
                self.assertIn("Security Audit Report", content)
                self.assertIn("HTTP/1.1 200 OK", content)


if __name__ == "__main__":
    unittest.main()
