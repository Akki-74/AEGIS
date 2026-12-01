"""
tests.test_web — Comprehensive test suite for the AEGIS web interface and APIs.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from aegis.web.app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client(tmp_path):
    app = create_app(repo_root=REPO_ROOT, test_config={"TESTING": True, "AEGIS_DB": tmp_path / "cases.db", "AEGIS_LOG_DIR": tmp_path})
    with app.test_client() as client:
        yield client


def test_index_redirect(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/workbench/" in resp.headers["Location"]


def test_dashboard_page(client):
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Security Operations Dashboard" in html
    assert "Correlated Incidents" in html
    assert "Detection Rules Active" in html


def test_incidents_page(client):
    resp = client.get("/incidents")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Incident Synthesis & Attack Graph Studio" in html
    assert "SELECT INCIDENT" in html


def test_correlate_page(client):
    resp = client.get("/correlate")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Interactive Correlation Studio" in html
    assert "Sliding Window" in html


def test_rules_page(client):
    resp = client.get("/rules")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Sigma Detection Engineering Studio" in html
    assert "Compiled SIEM Query" in html


def test_playbooks_page(client):
    resp = client.get("/playbooks")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Incident Response & Safe Containment Studio" in html
    assert "Execution Safety Mode" in html


def test_sessions_page(client):
    resp = client.get("/sessions")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Operational Shift Log & Engineering Journal" in html


def test_metrics_page(client):
    resp = client.get("/metrics")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Empirical Evaluation & MITRE ATT&CK Matrix" in html
    assert "Noise Reduction" in html
    assert "Recorded Windows telemetry" in html
    assert "5489 / 5489" in html


def test_api_correlate_preset(client):
    payload = {
        "dataset_preset": "full_attack_chain",
        "window_minutes": 30,
        "gap_minutes": 10,
    }
    resp = client.post("/api/correlate", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["raw_alert_count"] == 20
    assert data["incident_count"] >= 1
    assert data["noise_reduction_pct"] > 0


def test_api_correlate_custom(client):
    fixture_path = REPO_ROOT / "tests" / "fixtures" / "benign" / "admin_powershell_session.json"
    with fixture_path.open("r", encoding="utf-8") as f:
        raw_alerts = json.load(f)

    payload = {
        "alerts": raw_alerts,
        "window_minutes": 30,
        "gap_minutes": 10,
    }
    resp = client.post("/api/correlate", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["raw_alert_count"] == len(raw_alerts)


def test_api_compile_rule(client):
    # Rule id for lsass_memory_access
    rule_id = "8a3f2b1e-4c5d-4e6f-9a7b-1c2d3e4f5a6b"
    resp = client.get(f"/api/rules/{rule_id}/compile?backend=elasticsearch")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "query" in data
    assert "lsass.exe" in data["query"]


def test_api_rule_fixtures(client):
    rule_id = "8a3f2b1e-4c5d-4e6f-9a7b-1c2d3e4f5a6b"
    resp = client.post(f"/api/rules/{rule_id}/test")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["passed"] is True
    assert data["positive_test"]["success"] is True
    assert data["negative_test"]["success"] is True


def test_api_playbook_dry_run(client):
    payload = {
        "filename": "credential_theft.yml",
        "hosts": ["WS01"],
        "users": ["victim_user"],
        "dry_run": True,
    }
    resp = client.post("/api/playbooks/run", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["plan"]["dry_run"] is True
    assert len(data["plan"]["recovery_plan"]) > 0


def test_api_playbook_guardrail_blocking(client):
    payload = {
        "filename": "credential_theft.yml",
        "hosts": ["DC01"],
        "dry_run": True,
        "allow_critical_target_override": False,
    }
    resp = client.post("/api/playbooks/run", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    # Check that DC01 was blocked by guardrail
    blocked_steps = [s for s in data["plan"]["step_results"] if s["status"] == "blocked"]
    assert len(blocked_steps) >= 1
    assert "Target Guardrail" in blocked_steps[0]["message"]


def test_api_session_note(client):
    payload = {
        "note": "Web test session note for automated verification.",
        "operator": "test_operator",
    }
    resp = client.post("/api/sessions/note", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["entry"]["user"] == "local-analyst"
