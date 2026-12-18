"""Interactive Analyst Investigation Simulator & Time-to-Triage (TTT) Grader."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aegis.cases import build_cases, case_bundle
from aegis.correlate.scoring import IncidentScorer
from aegis.eval.ttt import TTTAnalyzer, TTTExerciseResult
from aegis.ingest.replay import read_records


SIMULATOR_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "sim-lsass-chain",
        "title": "Enterprise Intrusion: MSHTA Dropper -> LSASS Dump -> DC01 Lateral Pivot",
        "difficulty": "Intermediate",
        "description": (
            "An intrusion unfolds across WORKSTATION01, SERVER01, and DC01 over ~15 minutes. "
            "Identify the initial ingress/trigger binary, full host blast radius, primary credential/evasion technique, and final verdict."
        ),
        "dataset_files": ["tests/fixtures/malicious/full_attack_chain.json"],
        "input_kind": "alerts",
        "answer_key": {
            "accepted_root_processes": ["mshta.exe", "c:\\windows\\system32\\mshta.exe", "explorer.exe"],
            "display_root_process": "mshta.exe",
            "affected_hosts": ["WORKSTATION01.corp.local", "SERVER01.corp.local", "DC01.corp.local"],
            "accepted_techniques": ["T1218.005", "T1003.001", "T1059.001", "T1021.002"],
            "primary_technique": "T1218.005",
            "verdict": "true_incident",
        },
        "hints": [
            "Trace backwards from DC01 lateral movement and beacon3.exe to SERVER01 and WORKSTATION01.",
            "Look at the earliest Sysmon Event 1 ProcessCreate at 09:00:00Z involving an HTTP payload.",
        ],
    },
    {
        "id": "sim-mixed-noise",
        "title": "Signal vs. Noise: Distinguishing Multi-Host Attack from Benign Admin PowerShell",
        "difficulty": "Advanced",
        "description": (
            "Routine administrative maintenance on WKS-ADMIN-01 is interleaved with an active multi-stage intrusion. "
            "Separate benign sysadmin telemetry from compromised endpoints and report ONLY the compromised hosts."
        ),
        "dataset_files": ["tests/fixtures/malicious/full_attack_chain.json", "tests/fixtures/benign/admin_powershell_session.json"],
        "input_kind": "alerts",
        "answer_key": {
            "accepted_root_processes": ["mshta.exe", "c:\\windows\\system32\\mshta.exe"],
            "display_root_process": "mshta.exe",
            "affected_hosts": ["WORKSTATION01.corp.local", "SERVER01.corp.local", "DC01.corp.local"],
            "accepted_techniques": ["T1218.005", "T1003.001", "T1059.001", "T1021.002"],
            "primary_technique": "T1003.001",
            "verdict": "true_incident",
        },
        "hints": [
            "Notice WKS-ADMIN-01 runs benign Get-Service and Get-Process cmdlets.",
            "Exclude benign administrative workstations from your compromised host scope.",
        ],
    },
    {
        "id": "sim-process-tree",
        "title": "Process Creation Provenance: LSASS Handle Access & Cross-Process Injection",
        "difficulty": "Foundational",
        "description": (
            "A 3-record Sysmon capture contains parent process birth, LSASS memory access (0x1010), and cross-process write access (0x0020). "
            "Pinpoint the initiating parent image and affected endpoint."
        ),
        "dataset_files": ["examples/replay/process-tree.json"],
        "input_kind": "events",
        "answer_key": {
            "accepted_root_processes": ["job.exe", "c:\\lab\\job.exe"],
            "display_root_process": "job.exe",
            "affected_hosts": ["LAB-01"],
            "accepted_techniques": ["T1003.001", "T1055"],
            "primary_technique": "T1003.001",
            "verdict": "true_incident",
        },
        "hints": [
            "Check Sysmon EventID 1 ParentImage for the lineage linking EventID 10 alerts.",
        ],
    },
    {
        "id": "sim-dual-benchmark",
        "title": "Overlapping Campaigns: Isolating Research Compromise from Maintenance",
        "difficulty": "Advanced",
        "description": (
            "Benchmark v1 interleaves two clusters plus scheduled inventory activity across LAB-WS01, LAB-WS02, and LAB-SRV01. "
            "Identify the outbound lateral pivot investigation hosts (Case A: research/server pivot) and initiating process GUID."
        ),
        "dataset_files": ["tests/fixtures/benchmark/v1/alerts.json"],
        "input_kind": "alerts",
        "answer_key": {
            "accepted_root_processes": ["p101", "process-start", "endpoint process alert"],
            "display_root_process": "p101",
            "affected_hosts": ["LAB-WS01", "LAB-SRV01"],
            "accepted_techniques": ["T1059.001", "T1021", "T1021.002"],
            "primary_technique": "T1021.002",
            "verdict": "true_incident",
        },
        "hints": [
            "Follow p101 -> p102 (dest_ip 192.0.2.20) on LAB-WS01 leading to server logon on LAB-SRV01.",
        ],
    },
]


def list_simulator_scenarios() -> list[dict[str, Any]]:
    """Return metadata for all simulator scenarios without exposing hidden answers."""
    return [
        {
            "id": s["id"],
            "title": s["title"],
            "difficulty": s["difficulty"],
            "description": s["description"],
            "input_kind": s["input_kind"],
            "hints": s["hints"],
        }
        for s in SIMULATOR_SCENARIOS
    ]


def _load_scenario_records(root: Path, scenario: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for rel in scenario["dataset_files"]:
        path = (root / rel).resolve()
        records.extend(read_records(path))
    return records


def launch_simulator_scenario(root: Path, scenario_id: str, mode: str = "aegis_graph") -> dict[str, Any]:
    """Prepare a live timed exercise package in either `aegis_graph` or `manual_query` mode."""
    if mode not in {"aegis_graph", "manual_query"}:
        raise ValueError("Mode must be 'aegis_graph' or 'manual_query'")
    scenario = next((s for s in SIMULATOR_SCENARIOS if s["id"] == scenario_id), None)
    if scenario is None:
        raise ValueError(f"Unknown simulator scenario: {scenario_id}")

    records = _load_scenario_records(root, scenario)
    snapshots, rejected = build_cases(records, source="simulator", input_kind=scenario["input_kind"])
    bundles = [case_bundle(item, []) for item in snapshots]
    scorer = IncidentScorer()
    from aegis.correlate.schema import Incident

    explanations = {
        b["incident"]["incident_id"]: scorer.explain(Incident.from_dict(b["incident"]))
        for b in bundles
    }

    # Sanitize raw events for manual search table so analysts examine realistic fields
    searchable_events: list[dict[str, Any]] = []
    for idx, rec in enumerate(records, 1):
        raw = rec.get("raw_event", rec)
        searchable_events.append({
            "index": idx,
            "timestamp": rec.get("timestamp") or rec.get("TimeCreated") or raw.get("TimeCreated", ""),
            "hostname": rec.get("hostname") or rec.get("Computer") or raw.get("Computer", ""),
            "username": rec.get("username") or rec.get("User") or rec.get("TargetUserName", ""),
            "event_id": rec.get("EventID") or raw.get("EventID", ""),
            "rule_name": rec.get("rule_name") or rec.get("RuleName") or raw.get("EventType", ""),
            "technique": rec.get("mitre_technique") or "",
            "image": rec.get("Image") or raw.get("Image") or rec.get("SourceImage") or "",
            "command_line": rec.get("CommandLine") or raw.get("CommandLine") or raw.get("ScriptBlockText") or "",
            "process_guid": rec.get("process_guid") or rec.get("ProcessGUID") or rec.get("ProcessGuid") or "",
            "parent_process_guid": rec.get("parent_process_guid") or rec.get("ParentProcessGUID") or rec.get("ParentProcessGuid") or "",
            "source_ip": rec.get("source_ip") or rec.get("SourceIp") or rec.get("IpAddress") or "",
            "dest_ip": rec.get("dest_ip") or rec.get("DestinationIp") or "",
            "raw": rec,
        })

    return {
        "scenario": {
            "id": scenario["id"],
            "title": scenario["title"],
            "difficulty": scenario["difficulty"],
            "description": scenario["description"],
            "hints": scenario["hints"],
        },
        "mode": mode,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "total_events": len(searchable_events),
        "rejected_count": len(rejected),
        "searchable_events": searchable_events,
        "bundles": bundles if mode == "aegis_graph" else [],
        "score_explanations": explanations if mode == "aegis_graph" else {},
    }


def grade_simulator_submission(
    *,
    scenario_id: str,
    mode: str,
    participant: str,
    root_process: str,
    affected_hosts: list[str],
    primary_technique: str,
    verdict: str,
    root_seconds: float,
    total_seconds: float,
) -> dict[str, Any]:
    """Score analyst findings against the scenario's hidden answer key."""
    scenario = next((s for s in SIMULATOR_SCENARIOS if s["id"] == scenario_id), None)
    if scenario is None:
        raise ValueError(f"Unknown simulator scenario: {scenario_id}")
    if mode not in {"aegis_graph", "manual_query"}:
        raise ValueError("Invalid mode")
    if not participant.strip():
        raise ValueError("Participant identifier is required")

    key = scenario["answer_key"]

    # 1. Root / initiating process check (40%)
    proc_norm = root_process.strip().casefold()
    proc_correct = any(
        proc_norm == ans.casefold() or (proc_norm and ans.casefold().endswith("\\" + proc_norm))
        for ans in key["accepted_root_processes"]
    )

    # 2. Affected hosts Jaccard similarity (30%)
    submitted_hosts = {h.strip().casefold() for h in affected_hosts if h.strip()}
    expected_hosts = {h.strip().casefold() for h in key["affected_hosts"]}
    # Allow short hostname match when FQDN expected (e.g., "workstation01" matches "workstation01.corp.local")
    matched_hosts = 0
    for exp in expected_hosts:
        short = exp.split(".")[0]
        if exp in submitted_hosts or short in submitted_hosts:
            matched_hosts += 1
    union_count = len(submitted_hosts | expected_hosts)
    extra_penalty = sum(
        1 for sub in submitted_hosts if sub not in expected_hosts and sub not in {h.split(".")[0] for h in expected_hosts}
    )
    host_score = max(0.0, matched_hosts / max(1, len(expected_hosts)) - 0.25 * extra_penalty) if union_count else 0.0

    # 3. Technique check (15%)
    tech_norm = primary_technique.strip().upper()
    tech_correct = tech_norm in {t.upper() for t in key["accepted_techniques"]}

    # 4. Verdict check (15%)
    verdict_correct = verdict.strip().lower() == key["verdict"].lower()

    accuracy = round(
        0.40 * (1.0 if proc_correct else 0.0)
        + 0.30 * host_score
        + 0.15 * (1.0 if tech_correct else 0.0)
        + 0.15 * (1.0 if verdict_correct else 0.0),
        4,
    )

    safe_root = max(0.5, float(root_seconds))
    safe_total = max(safe_root, float(total_seconds))

    return {
        "scenario_id": scenario_id,
        "mode": mode,
        "participant": participant.strip(),
        "accuracy": accuracy,
        "accuracy_pct": round(accuracy * 100, 1),
        "root_seconds": round(safe_root, 2),
        "total_seconds": round(safe_total, 2),
        "breakdown": {
            "root_process": {
                "correct": proc_correct,
                "submitted": root_process.strip(),
                "expected": key["display_root_process"],
            },
            "affected_hosts": {
                "score": round(host_score, 3),
                "submitted": sorted(submitted_hosts),
                "expected": key["affected_hosts"],
            },
            "primary_technique": {
                "correct": tech_correct,
                "submitted": tech_norm,
                "accepted": key["accepted_techniques"],
            },
            "verdict": {
                "correct": verdict_correct,
                "submitted": verdict.strip().lower(),
                "expected": key["verdict"],
            },
        },
    }


def summarize_simulator_ttt(attempts: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute paired Time-to-Triage speedup metrics from saved simulator attempts."""
    if not attempts:
        return {"paired_count": 0, "total_attempts": 0, "methods": [], "illustrative_baseline": TTTAnalyzer().summarize_ttt().to_dict(orient="records")}

    latest_by_key: dict[tuple[str, str, str], TTTExerciseResult] = {}
    for row in attempts:
        k = (str(row["participant"]), str(row["scenario_id"]), str(row["mode"]))
        if k not in latest_by_key:
            r_sec = max(0.1, float(row["root_seconds"]))
            t_sec = max(r_sec, float(row["total_seconds"]))
            latest_by_key[k] = TTTExerciseResult(
                participant_id=str(row["participant"]),
                scenario_name=str(row["scenario_id"]),
                method=str(row["mode"]),
                time_to_root_cause_sec=r_sec,
                time_to_full_blast_radius_sec=t_sec,
                accuracy_score=max(0.0, min(1.0, float(row["accuracy"]))),
            )

    pairs: dict[tuple[str, str], list[TTTExerciseResult]] = {}
    for res in latest_by_key.values():
        pairs.setdefault((res.participant_id, res.scenario_name), []).append(res)

    paired_trials = [t for group in pairs.values() if len(group) == 2 for t in group]
    methods = TTTAnalyzer().summarize_ttt(paired_trials).to_dict(orient="records") if paired_trials else []
    return {
        "paired_count": len(paired_trials) // 2,
        "total_attempts": len(attempts),
        "methods": methods,
        "illustrative_baseline": TTTAnalyzer().summarize_ttt().to_dict(orient="records"),
    }
