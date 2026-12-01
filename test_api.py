# Copyright (c) 2026 NewtWOHRK DIHTEKSHN. Licensed under the MIT License.
"""End-to-end FastAPI endpoint and security hardening tests."""

import re

from fastapi.testclient import TestClient

from nids.security import (
    SessionSecurityManager,
    sanitize_csv_cell,
    sanitize_filename,
    validate_ip_address,
)
from nids.server import create_app, state


def test_security_helpers() -> None:
    assert validate_ip_address(" 185.220.101.42 ") == "185.220.101.42"
    assert validate_ip_address("2001:db8::1") == "2001:db8::1"
    for bad in ["1.2.3.4 && calc.exe", "not-an-ip", "999.999.1.1", ""]:
        try:
            validate_ip_address(bad)
            raise AssertionError(f"Expected ValueError for {bad}")
        except ValueError:
            pass

    assert sanitize_filename("../../etc/passwd.pcap") == "passwd.pcap"
    assert sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert sanitize_csv_cell("Normal") == "Normal"
    assert SessionSecurityManager.is_allowed_host("127.0.0.1:8765") is True
    assert SessionSecurityManager.is_allowed_host("evil.attacker.com:8765") is False


def test_api_security_and_endpoints_end_to_end() -> None:
    assert state.detector.is_ready, "Pre-trained model bundle must exist before API tests"

    app = create_app()
    with TestClient(app) as client:
        # 1. DNS rebinding protection: reject unexpected Host header
        r_rebinding = client.get("/api/status", headers={"Host": "evil.example.com"})
        assert r_rebinding.status_code == 403

        # 2. Unauthenticated API calls must fail with 401
        assert client.get("/api/status").status_code == 401
        assert client.post("/api/simulate", json={"scenario": "PortScan", "count": 4}).status_code == 401

        # 3. Root dashboard injects per-session token and strict security headers
        r_home = client.get("/")
        assert r_home.status_code == 200
        assert r_home.headers.get("X-Frame-Options") == "DENY"
        assert r_home.headers.get("X-Content-Type-Options") == "nosniff"
        assert "script-src 'self'" in r_home.headers.get("Content-Security-Policy", "")
        assert "Copyright" in r_home.text

        m = re.search(r'<meta name="nids-token" content="([^"]+)"', r_home.text)
        assert m is not None
        auth_headers = {"X-NIDS-Token": m.group(1)}

        # 4. Authenticated API requests succeed
        r_status = client.get("/api/status", headers=auth_headers)
        assert r_status.status_code == 200
        body = r_status.json()
        assert body["model"]["ready"] is True
        assert body["security"]["csrf_protected"] is True
        assert "Copyright" in body["copyright"]

        r_sim = client.post(
            "/api/simulate", json={"scenario": "PortScan", "count": 4}, headers=auth_headers
        )
        assert r_sim.status_code == 200
        sim_data = r_sim.json()
        assert sim_data["count"] == 4
        assert any(e["is_threat"] for e in sim_data["events"])

        r_pcap = client.post("/api/analyze/sample-pcap", headers=auth_headers)
        assert r_pcap.status_code == 200
        assert r_pcap.json()["flows_extracted"] >= 10

        # 5. Blocklist rejects command-injection payloads and accepts valid IPs
        r_bad_ip = client.post(
            "/api/blocklist/add",
            json={"ip": "1.2.3.4 & whoami", "reason": "test"},
            headers=auth_headers,
        )
        assert r_bad_ip.status_code == 400

        r_block = client.post(
            "/api/blocklist/add",
            json={"ip": "185.220.101.42", "reason": "PortScan"},
            headers=auth_headers,
        )
        assert r_block.status_code == 200
        assert "netsh advfirewall" in r_block.json()["firewall_cmd"]

        # 6. Export works with token and includes copyright
        r_export = client.get(f"/api/export/report?fmt=html&token={m.group(1)}")
        assert r_export.status_code == 200
        assert "NewtWOHRK DIHTEKSHN" in r_export.text
        assert "Copyright" in r_export.text
