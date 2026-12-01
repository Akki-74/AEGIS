import json
import sqlite3
from pathlib import Path

from click.testing import CliRunner

from aegis.cli import main
from aegis.web.app import create_app
from aegis.workbench import CaseStore


FIXTURE = Path(__file__).parent / "fixtures/benchmark/v1/alerts.json"


def test_checkpoint_restart_and_change_consumer(tmp_path, monkeypatch):
    database = tmp_path / "local.db"
    monkeypatch.setenv("AEGIS_DB", str(database))
    client = create_app(test_config={"TESTING": True}).test_client()
    records = json.loads(FIXTURE.read_text())
    first = client.post("/api/v1/replays", json={"records": records[:1]}).json
    cid = first["incidents"][0]["incident_id"]
    path = "/api/v1/cases/" + cid
    v1 = client.get(path + "/export?revision=1").json
    client.post(path + "/notes", json={"message": "Initial assessment"})
    client = create_app(test_config={"TESTING": True}).test_client()
    payload = {"records": [records[0], *reversed(records[1:])]}
    assert client.post("/api/v1/replays", json=payload).status_code == 200
    bundle = client.get(path).json
    assert bundle["incident"]["revision"] == 2
    assert bundle["notes"][0]["message"] == "Initial assessment"
    assert v1 == client.get(path + "/export?revision=1").json
    assert v1["incident"]["alert_count"] < bundle["incident"]["alert_count"]
    assert client.get(path + "/export?revision=3").status_code == 404
    expected = CaseStore(tmp_path / "reference.db").replay(records)
    def evidence(cases):
        return {tuple(sorted(a["alert_id"] for a in c["alerts"])): c["evidence_graph"] for c in cases}
    assert evidence(expected["incidents"]) == evidence(CaseStore(database).incidents())
    events = client.get(path + "/revisions").json["events"]
    assert [e["revision"] for e in events] == [1, 2]
    assert events[-1]["delta"]["added_relationships"]
    cursor = client.get("/api/v1/changes").json["next_cursor"]
    client.post("/api/v1/replays", json=payload)
    assert client.get("/api/v1/changes?after="+str(cursor)).json["events"] == []

    node = bundle["graph"]["nodes"][0]["data"]["id"]
    observation = {"entity_id": node, "attribute": "owner", "value": "Infrastructure",
                   "source": "inventory.csv", "observed_at": "2026-01-01T00:00:00Z"}
    for _ in range(2):
        assert client.post(path + "/context", json=observation).json["revision"] == 3
    client.post("/api/v1/replays", json=payload)
    output = CliRunner().invoke(main, ["changes", "--after", str(cursor)])
    assert output.exit_code == 0
    event = json.loads(output.output)
    assert event["kind"] == "enriched" and event["case_id"] == cid
    assert event["delta"]["observation"]["source"] == "inventory.csv"
    assert client.get(path).json["incident"]["entity_context"][0]["value"] == "Infrastructure"
    assert "Infrastructure" not in client.get(path + "/export?redact=1").text


def test_migration_and_policy_isolation(tmp_path):
    path = tmp_path / "old.db"
    events = json.loads(FIXTURE.read_text())[:1]
    store = CaseStore(path)
    old = store.replay(events)["incidents"][0]
    cid = old["incident_id"]
    store.add_note(cid, "analyst", "Imported note")
    # Reproduce the earlier schema and stored snapshot.
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE run_versions")
        db.execute("DROP TABLE revisions")
        db.execute("DROP TABLE investigations")
        del old["revision"], old["entity_context"]
        db.execute("UPDATE cases SET snapshot=?", (json.dumps(old),))
    store = CaseStore(path)
    assert store.bundle(cid, 1)["notes"][0]["message"] == "Imported note"
    assert store.replay(events)["incidents"][0]["incident_id"] == cid
    assert len(store.changes()) == 1
    assert store.replay(events, environment="other")["incidents"][0]["incident_id"] != cid


def test_late_bridge_keeps_case_urls_and_notes(tmp_path):
    store = CaseStore(tmp_path / "merge.db")
    def event(minute):
        return {"timestamp": f"2026-01-01T00:{minute:02}:00Z", "source_record_id": str(minute),
                "hostname": "lab01", "username": "analyst", "rule_id": "demo", "logon_id": "s1"}
    first = store.replay([event(0)])["incidents"][0]["incident_id"]
    last_run = store.replay([event(18)])
    last = last_run["incidents"][0]["incident_id"]
    assert last != first
    store.add_note(last, "tester", "Later observation")
    store.replay([event(9)])
    assert len(store.incidents()) == 1
    assert store.bundle(last)["incident"]["incident_id"] == first
    assert store.bundle(first)["notes"][0]["message"] == "Later observation"
    assert store.run(last_run["run_id"])["case_revisions"] == {last: 1}
    assert store.bundle(last, 1)["incident"]["alert_count"] == 1
    assert store.changes(cid=last)[-1]["delta"]["merged_into"] == first
