from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from aegis.cases import build_cases
from aegis.workbench import CaseStore


START = datetime(2025, 5, 1, tzinfo=UTC)
PARENT, CHILD, CONSOLE, OTHER = [str(UUID(int=i)) for i in range(12, 16)]
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def access(actor, target, seconds):
    return {"EventID": 10, "Channel": CHANNEL, "Computer": "LAB", "timestamp": (START + timedelta(seconds=seconds)).isoformat(),
            "SourceProcessGuid": actor, "TargetProcessGuid": target, "GrantedAccess": "0x1010",
            "TargetImage": r"C:\Windows\System32\lsass.exe", "source_record_id": actor}


def creation(**changes):
    return {"EventID": 1, "Channel": CHANNEL, "Computer": "LAB", "timestamp": START.isoformat(),
            "ProcessGuid": CHILD, "ParentProcessGuid": PARENT, "Image": "worker.exe", "ParentImage": "job.exe",
            "source_record_id": "create-42", **changes}


def proofs(case):
    return [r for edge in case["evidence_graph"]["edges"] for r in edge["data"]["evidence_records"]
            if r["link_type"] == "observed_process_creation"]


def test_creation_late_arrival_revises_cases_once(tmp_path):
    store = CaseStore(tmp_path / "case.db")
    alerts = [access(PARENT, OTHER, 1), access(CONSOLE, CHILD, 2)]
    before = store.replay(alerts, input_kind="events")["incidents"]
    assert len(before) == 2
    after, = store.replay([creation()], input_kind="events")["incidents"]
    assert after["alert_count"] == 2
    proof, = proofs(after)
    assert proof["supporting_record"]["source_record_id"] == "create-42" and proof["merge_witnesses"]
    assert set(proof["alert_ids"]) == {a["alert_id"] for a in after["alerts"]}
    reopened = CaseStore(store.path)
    assert not reopened.replay([creation()], input_kind="events")["incidents"]
    again, = reopened.replay(alerts[::-1], input_kind="events")["incidents"]
    assert again["revision"] == after["revision"]
    assert all(reopened.bundle(c["incident_id"], 1)["incident"]["alert_count"] == 1 for c in before)
    with pytest.raises(ValueError, match="Conflicting process creation"):
        reopened.replay([creation(ParentProcessGuid=OTHER)], input_kind="events")
    assert reopened.incidents() == [again]


def test_context_only_batch_survives_restart_and_works_in_stateless_replay(tmp_path):
    path = tmp_path / "cases.db"
    assert not CaseStore(path).replay([creation()], input_kind="events")["incidents"]
    detections = [access(PARENT, OTHER, 1), access(CONSOLE, CHILD, 2)]
    result, = CaseStore(path).replay(detections, input_kind="events")["incidents"]
    snapshots, rejected = build_cases([*detections, creation()], input_kind="events")
    assert not rejected and snapshots[0]["evidence_graph"] == result["evidence_graph"]


@pytest.mark.parametrize("changes", [
    {"Computer": "LAB2"}, {"boot_id": "new"}, {"asset_id": "distinct"},
    {"timestamp": (START + timedelta(seconds=4)).isoformat()}, {"Channel": "Security"},
    {"ProcessGuid": str(UUID(int=0))},
])
def test_invalid_scope_or_future_creation_cannot_link(changes):
    cases, _ = build_cases([creation(**changes), access(PARENT, OTHER, 1), access(CONSOLE, CHILD, 2)], input_kind="events")
    assert len(cases) == 2 and not any(proofs(c) for c in cases)


def test_shared_parent_visible_across_siblings_without_merge():
    # Both children fire a detection. The parent also appears in the firing alerts.
    parent = {"ParentImage": r"C:\Windows\System32\services.exe", "Image": r"C:\Windows\System32\mshta.exe",
              "CommandLine": "mshta.exe javascript:demo"}
    cases, rejected = build_cases([creation(**parent), creation(**parent, ProcessGuid=OTHER, source_record_id="create-43")],
                                  input_kind="events")
    assert not rejected and len(cases) == 2
    for case in cases:
        proof, = proofs(case)
        assert proof["supporting_record"]["parent"] == PARENT and not proof["merge_witnesses"]


def test_common_ancestor_and_conflicting_births_do_not_bridge_children():
    events = [access(CHILD, OTHER, 1), access(CONSOLE, OTHER, 2)]
    cases, _ = build_cases([*events, creation(), creation(ProcessGuid=CONSOLE, source_record_id="create-43")], input_kind="events")
    assert len(cases) == 2 and all(proofs(case) for case in cases)
    cases, _ = build_cases([creation(), creation(ParentProcessGuid=OTHER, source_record_id="conflict"),
                            access(PARENT, OTHER, 1), access(CONSOLE, CHILD, 2)], input_kind="events")
    assert len(cases) == 2 and not any(proofs(case) for case in cases)


def test_observed_long_lived_parent_is_context_only():
    ancestor = creation(ProcessGuid=PARENT, ParentProcessGuid=OTHER, source_record_id="parent-birth",
                        timestamp=(START - timedelta(hours=4)).isoformat())
    records = [ancestor, creation(), access(PARENT, OTHER, 1), access(CONSOLE, CHILD, 2)]
    cases, rejected = build_cases(records, input_kind="events")
    assert not rejected and len(cases) == 2
    assert all(not proof["merge_witnesses"] for case in cases for proof in proofs(case))
