import json
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError

import pytest

from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.entity_resolution import EntityResolver
from aegis.correlate.schema import Alert, EntityType
from aegis.ingest.replay import normalize_records, read_records
from aegis.ingest.search import SearchSource

FIXTURES = Path(__file__).parent / "fixtures"


def test_replay_preserves_raw_records_and_stable_provenance():
    events = read_records(FIXTURES / "public_datasets/otrf_attack_sample.json")
    alerts, rejected = normalize_records(events, input_kind="events")
    second, _ = normalize_records(reversed(events), input_kind="events")
    assert not rejected
    assert {a.mitre_technique for a in alerts} >= {"T1105", "T1003.001", "T1558.003"}
    assert sorted(a.alert_id for a in alerts) == sorted(a.alert_id for a in second)
    for a in alerts:
        assert a.raw_event in events
        assert len(a.extra["rule_version"]) == 64
        assert a.to_dict() == Alert.from_dict(a.to_dict()).to_dict()
    again, errors = normalize_records([a.to_dict() for a in alerts])
    assert not errors
    assert [a.alert_id for a in again] == [a.alert_id for a in alerts]


def test_json_jsonl_timestamp_validation_and_deduplication(tmp_path):
    record = {"timestamp": "2025-06-20T20:30:00+05:30", "hostname": "n1", "rule_id": "r", "network_session_id": "c1"}
    envelope, lines = tmp_path / "events.json", tmp_path / "events.jsonl"
    envelope.write_text(json.dumps({"schema_version": 1, "records": [record]}))
    lines.write_text(json.dumps(record) + "\n")
    assert read_records(lines) == read_records(envelope)
    alerts, errors = normalize_records([record, record, {"hostname": "n1"}, {**record, "timestamp": "2025-06-20"}])
    assert len(alerts) == 1 and alerts[0].timestamp.isoformat() == "2025-06-20T15:00:00+00:00"
    assert alerts[0].network_session_id == "c1"
    assert [error["record"] for error in errors] == [3, 4]
    lines.write_text(json.dumps(record) + "\n{\n")
    with pytest.raises(ValueError, match="line 2"):
        read_records(lines)
    envelope.write_text('{"schema_version": 2, "records": []}')
    with pytest.raises(ValueError, match="schema_version"):
        read_records(envelope)


def test_asset_environment_boot_scope_and_fallback():
    event = read_records(FIXTURES / "benign/admin_powershell_session.json")[0]
    one, _ = normalize_records([{**event, "asset_id": "asset", "boot_id": "b1"}], environment="east")
    another, _ = normalize_records([{**event, "asset_id": "asset", "boot_id": "b2"}], environment="west")
    assert one[0].alert_id != another[0].alert_id
    assert len(CorrelationEngine().process(one + another)) == 2
    same_env, _ = normalize_records([{**event, "asset_id": "asset", "boot_id": "b2"}], environment="east")
    sessions = [e for e in EntityResolver().resolve(one + same_env) if e.entity_type == EntityType.LOGON_SESSION]
    assert len(sessions) == 2
    assert all(e.attributes["boot_scoped"] for e in sessions)
    legacy, _ = normalize_records([event])
    session = next(e for e in EntityResolver().resolve(legacy) if e.entity_type == EntityType.LOGON_SESSION)
    assert not session.attributes["boot_scoped"]


def test_ecs_search_event_fields():
    event = read_records(FIXTURES / "public_datasets/otrf_attack_sample.json")[0]
    record = {"@timestamp": event["TimeCreated"], "event": {"code": 1, "id": "record"},
              "host": {"id": "asset", "name": "wks", "boot": {"id": "b"}},
              "winlog": {"logon": {"id": "s"}, "channel": event["Channel"]},
              "process": {"entity_id": "p", "executable": event["Image"], "command_line": event["CommandLine"]}}
    alerts, rejected = normalize_records([record], input_kind="events")
    assert not rejected and len(alerts) == 1
    a = alerts[0]
    assert (a.logon_id, a.process_guid, a.extra["asset_id"], a.extra["boot_id"]) == ("s", "p", "asset", "b")
    assert a.extra["source_record_id"] == "record" and a.mitre_technique == "T1105"


def test_search_retries_pages_and_checkpoint_order(tmp_path, monkeypatch):
    source = SearchSource("https://search.example", "alerts-*", page_size=1)
    seen = []
    docs = read_records(FIXTURES / "benign/admin_powershell_session.json")

    def open_page(request, timeout):
        payload = json.loads(request.data)
        seen.append(payload.get("search_after"))
        if len(seen) == 1:
            raise HTTPError(request.full_url, 503, "unavailable", {}, BytesIO())
        i = 0 if "search_after" not in payload else int(payload["search_after"][1]) + 1
        hits = [{"_source": docs[i], "_index": "alerts-1", "_id": str(i), "sort": [99, str(i)]}] if i < 2 else []
        return BytesIO(json.dumps({"hits": {"hits": hits}}).encode())

    monkeypatch.setattr(source.opener, "open", open_page)
    cursor_path = tmp_path / "checkpoint.sqlite"
    first, partial_cursor = source.read(cursor_path, limit=1)
    records, cursor = source.read(cursor_path)
    assert seen == [None, None, None, [99, "0"], [99, "1"]]
    assert records[0] == first[0] and len(records) == 2
    assert json.loads(records[0]["source_record_id"]) == ["alerts-1", "0"]
    source.commit(cursor_path, cursor)
    source.commit(cursor_path, cursor)
    with pytest.raises(ValueError, match="concurrently"):
        source.commit(cursor_path, partial_cursor)
    assert not source.read(cursor_path)[0]


def test_search_configuration_and_incomplete_read(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="HTTPS"):
        SearchSource("http://plain.example", "alerts")
    with pytest.raises(ValueError, match="credentials"):
        SearchSource("https://user:password@search.example", "alerts")
    source = SearchSource("https://search.example", "alerts")
    monkeypatch.setattr(source.opener, "open", lambda *a, **k: BytesIO(b'{"timed_out": true}'))
    with pytest.raises(ValueError, match="partial page"):
        source.read(tmp_path / "checkpoint")
