import json
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.error import URLError

import pytest
from click.testing import CliRunner

from aegis.eval.field import score_reviews, triage_summary, triage_trial
from aegis.eval.incremental import benchmark, signatures
from aegis.eval.pilot import pilot
from aegis.ingest.replay import read_records
from aegis.integrations import deliver_tickets, import_inventory
from aegis.workbench import CaseStore

ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT / "examples/replay/process-tree.json"


def test_pilot_restart_evidence_inventory_and_ticket_mirror(tmp_path):
    result = CliRunner().invoke(pilot, ["--state-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["retry_verified"] and (report["alerts_verified"], report["cases_verified"]) == (2, 1)
    store = CaseStore(tmp_path / "cases.sqlite3")
    inventory = read_records(ROOT / "examples/evaluation/pilot-inventory.json")
    assert import_inventory(store, inventory) == {"observations": 2, "matched_cases": 1, "unmatched_entities": []}
    case, = store.incidents()
    import_inventory(store, inventory)
    assert store.incidents()[0]["revision"] == case["revision"]
    destination = tmp_path / "tickets.sqlite3"
    first = deliver_tickets(store, destination, limit=1)
    rest = deliver_tickets(store, destination)
    assert first["delivered"] == 1 and rest["delivered"] > 0
    assert deliver_tickets(store, destination)["delivered"] == 0
    with closing(sqlite3.connect(destination)) as db:
        payload, = db.execute("SELECT payload FROM tickets").fetchone()
    ticket = json.loads(payload)
    assert ticket["revision"] == case["revision"] and ticket["summary"]["alert_count"] == 2
    assert "lab-01" not in payload.lower() and "example-device" not in payload


def test_webhook_retry_keeps_same_event_identity(tmp_path, monkeypatch):
    store = CaseStore(tmp_path / "cases.db")
    store.replay(read_records(RECORDS), input_kind="events")
    requests = []

    class Receiver:
        def open(self, req, timeout):
            requests.append((req.headers, req.data))
            if len(requests) == 1:
                raise URLError("unavailable")
            return self

        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr("aegis.integrations.build_opener", lambda *args: Receiver())
    args = (store, tmp_path / "mirror.db", "https://receiver.invalid/events")
    with pytest.raises(URLError):
        deliver_tickets(*args)
    assert deliver_tickets(*args)["delivered"] == 1
    assert requests[0] == requests[1] and any(k.lower() == "idempotency-key" for k in requests[0][0])


def test_disjoint_ingest_rebuilds_on_overlap_and_reused_alert_id(tmp_path):
    assert benchmark(6, 2, 2)["alerts_processed"] == 12
    store, reference = CaseStore(tmp_path/"paged"), CaseStore(tmp_path/"reference")
    first = {"timestamp": "2025-01-01T00:00:00Z", "hostname": "a", "rule_id": "r", "source_record_id": "1"}
    second = {**first, "hostname": "b", "source_record_id": "2"}
    store.replay([first])
    assert store.replay([second])["correlation_work"]["strategy"] == "disjoint_batch"
    with pytest.raises(ValueError, match="conflicts"):
        store.replay([{**first, "hostname": "changed"}])
    bridge = {**second, "source_record_id": "3", "username": "lab-user"}
    assert store.replay([bridge])["correlation_work"] == {"strategy": "scope_rebuild", "alerts_processed": 3}
    reference.replay([first, second, bridge])
    assert signatures(store) == signatures(reference)


def test_rule_measurement_counts_only_labeled_judgments():
    _, event, _ = read_records(RECORDS)
    rid = "8a3f2b1e-4c5d-4e6f-9a7b-1c2d3e4f5a6b"
    rows = [{"event": event, "labels": {rid: "negative"}}]
    result = score_reviews(rows)
    assert result["micro"]["fp"] == 1 and result["micro"]["recall"] is None
    with pytest.raises(ValueError, match="unique"):
        score_reviews(rows * 2)


def test_clocked_trials_score_both_methods_and_ignore_unpaired_rows(tmp_path, monkeypatch):
    ticks = iter((0., 10., 30., 100., 105., 115.))
    monkeypatch.setattr("aegis.eval.field.perf_counter", lambda: next(ticks))
    key = tmp_path / "answer.json"
    key.write_text(json.dumps({"root_process": "parent.exe", "affected_hosts": ["a", "b"]}))
    db = str(tmp_path / "trials.db")
    args = ["--database", db, "--participant", "test", "--scenario", "pair1", "--answer-key", str(key)]
    runner = CliRunner()
    for i, method in enumerate(("manual_query", "aegis_graph")):
        result = runner.invoke(triage_trial, [*args, "--method", method], input="y\nPARENT.EXE\nb,A\n")
        assert result.exit_code == 0, result.output
        report = json.loads(runner.invoke(triage_summary, [db]).output)
        assert report["completed_pairs"] == i and report["unpaired_trials"] == 1-i
    assert all(row["mean_accuracy"] == 1 for row in report["methods"])
    assert runner.invoke(triage_trial, [*args, "--method", "manual_query"]).exit_code != 0
