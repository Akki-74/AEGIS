import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from werkzeug.security import generate_password_hash

from aegis.web.app import create_app


def test_saved_case_round_trip(tmp_path):
    root = Path(__file__).resolve().parents[1]
    settings = {"TESTING": True, "AEGIS_DB": tmp_path / "case.db", "AEGIS_LOG_DIR": tmp_path}
    client = create_app(test_config=settings).test_client()
    alerts = json.loads((root / "tests/fixtures/benchmark/v1/alerts.json").read_text())
    payload = {"records": alerts + [{"timestamp": "bad"}], "schema_version": 1}
    run = client.post("/api/v1/replays", json=payload).get_json()
    assert len(run["rejected"]) == 1
    info = client.get("/api/v1/replays/" + run["run_id"]).json
    assert info["rejected"] == run["rejected"] and info["incident_ids"]
    case_id = run["incidents"][0]["incident_id"]
    path = f"/api/v1/cases/{case_id}"
    assert client.post(path + "/notes", json={"message": "reviewed-secret"}).status_code == 201
    def retry(_):
        return create_app(test_config=settings).test_client().post(
            "/api/v1/replays", json={"alerts": alerts[::-1]}).get_json()["incidents"]
    with ThreadPoolExecutor(2) as pool:
        for cases in pool.map(retry, range(2)):
            assert [c["incident_id"] for c in cases] == [c["incident_id"] for c in run["incidents"]]
    client = create_app(test_config=settings).test_client()
    assert len(client.get("/api/v1/cases").json["incidents"]) == len(run["incidents"])
    bundle = client.get(path + "/export").json
    assert bundle["schema_version"] == 1 and bundle["notes"][0]["message"] == "reviewed-secret"
    ids = {a["alert_id"] for a in bundle["incident"]["alerts"]}
    assert len(bundle["timeline"]) == len(ids)
    assert bundle["graph"]["edges"]
    for edge in bundle["graph"]["edges"]:
        for evidence in edge["data"]["evidence_records"]:
            assert evidence["reason"] and set(evidence["alert_ids"]) <= ids
    assert client.get(f"/api/incident/{case_id}/graph").json["graph"] == bundle["graph"]
    summary = client.get(path + "/export?redact=1").json
    assert summary["redacted"] and "reviewed-secret" not in json.dumps(summary)
    assert all(host not in json.dumps(summary) for host in bundle["incident"]["hosts"])
    assert {"export", "note", "replay"} <= {e["action"] for e in client.get("/api/v1/audit").json["entries"]}


def test_shared_console_requires_authenticated_identity(tmp_path):
    users = tmp_path / "users.json"
    users.write_text(json.dumps({"analyst": generate_password_hash("test password")}))
    client = create_app(test_config={"AEGIS_DB": tmp_path / "cases.db", "AEGIS_USERS_FILE": users}).test_client()
    assert client.get("/api/v1/cases").status_code == 401
    assert client.get("/api/v1/cases", auth=("analyst", "test password")).status_code == 200
    assert client.post("/api/v1/replays", json={}, auth=("analyst", "test password"),
                       headers={"Origin": "https://outside.invalid"}).status_code == 403

