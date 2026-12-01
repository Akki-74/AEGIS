from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
import networkx as nx

from aegis.cases import build_cases
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.schema import Alert
from aegis.correlate.windowing import TemporalClusterer

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
START = datetime(2023, 1, 1, tzinfo=UTC)
A, B, C, D = (str(UUID(int=i)) for i in range(10, 14))


def record(source, target, seconds):
    return {"EventID": 10, "Channel": CHANNEL, "SourceProcessGUID": source, "TargetProcessGUID": target,
            "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010",
            "Computer": "host1", "timestamp": (START + timedelta(seconds=seconds)).isoformat()}


def test_role_change_preserves_auditable_evidence_on_event_replay():
    first = record(A, "{" + B.upper() + "}", 0)
    second = {"winlog": {"channel": CHANNEL, "event_id": 10, "event_data": {
                  "SourceProcessGuid": B, "TargetProcessGuid": C, "TargetImage": first["TargetImage"],
                  "GrantedAccess": "0x1010"}},
              "host": {"name": "host1"}, "@timestamp": (START + timedelta(seconds=2)).isoformat()}
    cases, rejected = build_cases([second, first], input_kind="events")
    assert not rejected and len(cases) == 1 and cases[0]["alert_count"] == 2
    assert cases == build_cases([first, second], input_kind="events")[0]
    records = [r for edge in cases[0]["evidence_graph"]["edges"] for r in edge["data"]["evidence_records"]
               if r["link_type"] == "process_access_sequence"]
    earlier, later = cases[0]["alerts"]
    assert len(records) == 1
    assert records[0]["source_alert_id"] == earlier["alert_id"]
    assert records[0]["target_alert_id"] == later["alert_id"]
    assert not records[0]["is_direct_causal"] and records[0]["timestamp_delta_seconds"] == 2


@pytest.mark.parametrize(("source", "target", "seconds", "changes"), [
    (C, B, 1, {}), (B, C, 0, {}), (B, C, 2.001, {}), (B, C, -1, {}),
    (B, C, 1, {"Computer": "host2"}), (B, C, 1, {"extra": {"boot_id": "other"}}),
    (B, C, 1, {"extra": {"environment": "other"}}),
    (B, C, 1, {"EventID": 8}), (B, C, 1, {"Channel": "Security"}),
    (B, C, 1, {"process_guid": D}),
])
def test_role_change_rejects_ambiguous_or_unscoped_pairs(source, target, seconds, changes):
    first = Alert.from_dict(record(A, B, 0))
    second = Alert.from_dict({**record(source, target, seconds), **changes})
    assert len(CorrelationEngine().process([first, second])) == 2


@pytest.mark.parametrize("placeholder", ["", "unknown", str(UUID(int=0))])
def test_invalid_guid_cannot_bridge_two_records(placeholder):
    cases = CorrelationEngine().process([
        Alert.from_dict(record(A, placeholder, 0)), Alert.from_dict(record(placeholder, C, 1)),
    ])
    assert len(cases) == 2


def test_distinct_witness_pairs_on_one_edge_do_not_merge_each_other():
    alerts = [Alert.from_dict(record(A, B, index)) for index in range(4)]
    ids = [a.alert_id for a in alerts]
    graph = nx.Graph()
    graph.add_edge(A, B, alert_ids=set(ids), cluster_ids=set(), evidence_records=[
        {"link_type": "process_access_sequence", "source_alert_id": ids[index],
         "target_alert_id": ids[index+1], "timestamp_delta_seconds": 1} for index in (0, 2)
    ])
    groups = TemporalClusterer().cluster(graph, alerts)
    assert {frozenset(a.alert_id for a in g) for g in groups} == {frozenset(ids[:2]), frozenset(ids[2:])}
