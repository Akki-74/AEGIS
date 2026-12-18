"""Detection engineering health diagnostics, historical replay, and ATT&CK effectiveness."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import yaml

from aegis.eval.rule_evaluator import evaluate_detection_block, parse_condition
from aegis.ingest.replay import read_records
from aegis.pipelines.compile import RuleCompiler

# Core Enterprise ATT&CK tactics & flagship Windows/Linux techniques to visualize both covered & gap cells.
ATTACK_HEATMAP_CATALOG: dict[str, list[tuple[str, str]]] = {
    "Initial Access": [
        ("T1566", "Phishing"),
        ("T1190", "Exploit Public-Facing App"),
        ("T1078", "Valid Accounts"),
    ],
    "Execution": [
        ("T1059.001", "PowerShell"),
        ("T1218.005", "Mshta"),
        ("T1218.011", "Rundll32"),
        ("T1053.005", "Scheduled Task"),
    ],
    "Privilege Escalation": [
        ("T1134.004", "Parent PID Spoofing"),
        ("T1548.002", "Bypass User Account Control"),
    ],
    "Defense Evasion": [
        ("T1055", "Process Injection"),
        ("T1055.001", "DLL Injection"),
        ("T1055.012", "Process Hollowing"),
        ("T1562.001", "Impair Defenses"),
    ],
    "Credential Access": [
        ("T1003.001", "LSASS Memory"),
        ("T1558.003", "Kerberoasting"),
        ("T1558.004", "AS-REP Roasting"),
        ("T1649", "AD CS / Certificate Abuse"),
    ],
    "Discovery": [
        ("T1087.002", "Domain Account Discovery"),
        ("T1069.002", "Domain Groups Discovery"),
    ],
    "Lateral Movement": [
        ("T1021.002", "SMB / Windows Admin Shares"),
        ("T1021.006", "Windows Remote Management"),
    ],
    "Command And Control": [
        ("T1105", "Ingress Tool Transfer"),
        ("T1071.001", "Web Protocols"),
    ],
}

EXPECTED_TELEMETRY_CHANNELS: list[dict[str, Any]] = [
    {"id": "sysmon_1", "label": "Sysmon Event ID 1 (Process Create)", "channel": "microsoft-windows-sysmon/operational", "event_id": "1"},
    {"id": "sysmon_3", "label": "Sysmon Event ID 3 (Network Connect)", "channel": "microsoft-windows-sysmon/operational", "event_id": "3"},
    {"id": "sysmon_8", "label": "Sysmon Event ID 8 (CreateRemoteThread)", "channel": "microsoft-windows-sysmon/operational", "event_id": "8"},
    {"id": "sysmon_10", "label": "Sysmon Event ID 10 (ProcessAccess)", "channel": "microsoft-windows-sysmon/operational", "event_id": "10"},
    {"id": "sysmon_25", "label": "Sysmon Event ID 25 (ProcessTampering)", "channel": "microsoft-windows-sysmon/operational", "event_id": "25"},
    {"id": "security_4624", "label": "Windows Security 4624 (Logon)", "channel": "security", "event_id": "4624"},
    {"id": "security_4768_4769", "label": "Windows Security 4768/4769 (Kerberos)", "channel": "security", "event_id": "4769"},
    {"id": "security_4886", "label": "Windows Security 4886/4887 (AD CS)", "channel": "security", "event_id": "4886"},
    {"id": "powershell_4104", "label": "PowerShell ScriptBlock 4104", "channel": "microsoft-windows-powershell/operational", "event_id": "4104"},
    {"id": "linux_auditd", "label": "Linux Auditd EXECVE / SYSCALL", "channel": "linux-auditd", "event_id": "EXECVE"},
    {"id": "zeek_conn", "label": "Zeek Network Conn/DNS/HTTP", "channel": "zeek", "event_id": "conn"},
    {"id": "suricata_eve", "label": "Suricata NIDS Alerts (EVE)", "channel": "suricata", "event_id": "alert"},
]


def validate_sigma_yaml(raw_yaml: str) -> dict[str, Any]:
    """Validate Sigma rule YAML structure, UUIDv4, ATT&CK tags, and boolean condition AST."""
    if not isinstance(raw_yaml, str) or not raw_yaml.strip():
        return {"valid": False, "errors": ["Rule YAML content cannot be empty."], "warnings": [], "parsed": None}

    try:
        parsed = yaml.safe_load(raw_yaml)
    except Exception as exc:
        return {"valid": False, "errors": [f"YAML syntax error: {exc}"], "warnings": [], "parsed": None}

    if not isinstance(parsed, dict):
        return {"valid": False, "errors": ["Rule root must be a YAML mapping."], "warnings": [], "parsed": None}

    errors: list[str] = []
    warnings: list[str] = []
    required = ["title", "id", "status", "description", "logsource", "detection", "level"]
    missing = [k for k in required if not parsed.get(k)]
    if missing:
        errors.append(f"Missing required Sigma fields: {', '.join(missing)}")

    rid = str(parsed.get("id", ""))
    if rid:
        try:
            uuid.UUID(rid)
        except ValueError:
            errors.append(f"Rule 'id' is not a valid UUID: {rid}")

    tags = parsed.get("tags", [])
    if not isinstance(tags, list) or not any(str(t).lower().startswith("attack.") for t in tags):
        warnings.append("No MITRE ATT&CK 'attack.*' tag specified.")

    if not parsed.get("falsepositives"):
        warnings.append("Missing 'falsepositives' tuning guidance field.")

    detection = parsed.get("detection")
    if isinstance(detection, dict):
        cond = detection.get("condition")
        if not isinstance(cond, str) or not cond.strip():
            errors.append("detection.condition must be a non-empty expression string.")
        else:
            sel_names = tuple(k for k in detection if k != "condition")
            try:
                parse_condition(cond, sel_names)
            except ValueError as exc:
                errors.append(f"Condition syntax error: {exc}")
    else:
        errors.append("'detection' must be a YAML mapping.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "parsed": parsed,
    }


def evaluate_rule_diagnostics(
    root: Path,
    feedback_rows: list[dict[str, Any]] | None = None,
    stored_cases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute per-rule compilation, fixture pass rate, FP ratio, and silent channel health."""
    rules_dir = root / "rules"
    fixtures_dir = root / "tests" / "fixtures" / "rules"
    compiler = RuleCompiler(pipeline_name="sysmon_ecs")
    feedback_by_rule: dict[str, dict[str, int]] = {}
    for fb in feedback_rows or []:
        rid = str(fb.get("rule_id", ""))
        cls_name = str(fb.get("classification", ""))
        bucket = feedback_by_rule.setdefault(rid, {"true_positive": 0, "false_positive": 0, "benign_positive": 0, "needs_tuning": 0})
        if cls_name in bucket:
            bucket[cls_name] += 1

    rule_health: list[dict[str, Any]] = []
    failing_count = 0
    tested_techniques: set[str] = set()
    technique_stats: dict[str, dict[str, Any]] = {}

    for yml_file in sorted(rules_dir.rglob("*.yml")):
        rel_path = yml_file.relative_to(rules_dir).as_posix()
        raw = yml_file.read_text(encoding="utf-8")
        val = validate_sigma_yaml(raw)
        data = val.get("parsed") or {}
        rule_id = str(data.get("id", rel_path))
        title = str(data.get("title", yml_file.stem))
        level = str(data.get("level", "medium"))
        status = str(data.get("status", "experimental"))

        compile_ok = True
        compile_err = ""
        try:
            compiler.compile_rule(yml_file, backend="elasticsearch")
        except Exception as exc:
            compile_ok = False
            compile_err = str(exc)

        stem = yml_file.stem
        pos_file = fixtures_dir / f"{stem}_positive.json"
        neg_file = fixtures_dir / f"{stem}_negative.json"
        pos_ok: bool | None = None
        neg_ok: bool | None = None
        det = data.get("detection", {})
        if pos_file.exists() and isinstance(det, dict):
            raw_pos = json.loads(pos_file.read_text(encoding="utf-8"))
            evs = raw_pos if isinstance(raw_pos, list) else [raw_pos]
            pos_ok = any(evaluate_detection_block(det, ev) for ev in evs)
        if neg_file.exists() and isinstance(det, dict):
            raw_neg = json.loads(neg_file.read_text(encoding="utf-8"))
            evs = raw_neg if isinstance(raw_neg, list) else [raw_neg]
            neg_ok = not any(evaluate_detection_block(det, ev) for ev in evs)

        fixtures_passed = bool(pos_ok and neg_ok)
        fb_stats = feedback_by_rule.get(rule_id, {"true_positive": 0, "false_positive": 0, "benign_positive": 0, "needs_tuning": 0})
        total_fb = sum(fb_stats.values())
        fp_rate = round((fb_stats["false_positive"] / total_fb) * 100, 1) if total_fb else 0.0

        health_status = "healthy"
        if not val["valid"] or not compile_ok or (pos_ok is False or neg_ok is False):
            health_status = "failing"
            failing_count += 1
        elif fp_rate >= 30.0 or fb_stats["needs_tuning"] > 0:
            health_status = "needs_tuning"

        techs = [
            str(t).replace("attack.", "").upper()
            for t in data.get("tags", [])
            if str(t).lower().startswith("attack.t")
        ]
        if fixtures_passed:
            tested_techniques.update(techs)
        for t in techs:
            t_entry = technique_stats.setdefault(t, {"rules": [], "tested_passing": 0, "total_rules": 0, "fp_reports": 0})
            t_entry["rules"].append({"id": rule_id, "title": title, "level": level, "status": status, "tested": fixtures_passed})
            t_entry["total_rules"] += 1
            if fixtures_passed:
                t_entry["tested_passing"] += 1
            t_entry["fp_reports"] += fb_stats["false_positive"]

        rule_health.append({
            "rule_id": rule_id,
            "title": title,
            "rel_path": rel_path,
            "level": level,
            "status": status,
            "yaml_valid": val["valid"],
            "compile_ok": compile_ok,
            "compile_error": compile_err,
            "pos_fixture_ok": pos_ok,
            "neg_fixture_ok": neg_ok,
            "fixtures_passed": fixtures_passed,
            "feedback": fb_stats,
            "fp_rate_pct": fp_rate,
            "health_status": health_status,
            "techniques": techs,
        })

    # Telemetry channel health inspection across stored cases + bundled baselines
    observed_pairs: set[tuple[str, str]] = set()
    latest_channel_ts: dict[str, str] = {}

    def _inspect_event(raw: dict[str, Any], ts: str) -> None:
        winlog = raw.get("winlog", {}) if isinstance(raw.get("winlog"), dict) else {}
        ch = str(raw.get("Channel") or raw.get("channel") or winlog.get("channel") or "").casefold()
        eid = str(raw.get("EventID") or raw.get("event_id") or winlog.get("event_id") or raw.get("event_type") or raw.get("type") or "").strip()
        if "sysmon" in ch and eid:
            observed_pairs.add(("microsoft-windows-sysmon/operational", eid))
            latest_channel_ts[f"sysmon_{eid}"] = max(latest_channel_ts.get(f"sysmon_{eid}", ""), ts)
        elif "security" in ch and eid:
            observed_pairs.add(("security", eid))
            latest_channel_ts[f"security_{eid}"] = max(latest_channel_ts.get(f"security_{eid}", ""), ts)
        elif "powershell" in ch and eid:
            observed_pairs.add(("microsoft-windows-powershell/operational", eid))
            latest_channel_ts[f"powershell_{eid}"] = max(latest_channel_ts.get(f"powershell_{eid}", ""), ts)
        elif ch in ("linux-auditd", "auditd") or eid in ("EXECVE", "SYSCALL"):
            observed_pairs.add(("linux-auditd", "EXECVE"))
            latest_channel_ts["linux_auditd"] = max(latest_channel_ts.get("linux_auditd", ""), ts)
        elif ch == "zeek" or eid in ("conn", "dns", "http"):
            observed_pairs.add(("zeek", "conn"))
            latest_channel_ts["zeek_conn"] = max(latest_channel_ts.get("zeek_conn", ""), ts)
        elif ch == "suricata":
            observed_pairs.add(("suricata", "alert"))
            latest_channel_ts["suricata_eve"] = max(latest_channel_ts.get("suricata_eve", ""), ts)

    for case in stored_cases or []:
        for alert in case.get("alerts", []):
            raw_ev = alert.get("raw_event")
            if isinstance(raw_ev, dict):
                _inspect_event(raw_ev, str(alert.get("timestamp", "")))

    # Also check bundled full_attack_chain to distinguish live vs silent sources when DB is small
    chain_file = root / "tests" / "fixtures" / "malicious" / "full_attack_chain.json"
    baseline_channels: set[tuple[str, str]] = set()
    if chain_file.exists():
        for rec in read_records(chain_file):
            if isinstance(rec, dict):
                ch = str(rec.get("Channel", "")).casefold()
                eid = str(rec.get("EventID", ""))
                if ch and eid:
                    baseline_channels.add((ch, eid))

    telemetry_health: list[dict[str, Any]] = []
    silent_count = 0
    for spec in EXPECTED_TELEMETRY_CHANNELS:
        key = (spec["channel"], spec["event_id"])
        in_live = key in observed_pairs
        in_fixture = key in baseline_channels
        if in_live:
            ch_status = "active"
        elif in_fixture:
            ch_status = "idle_in_store"
        else:
            ch_status = "silent_missing"
            silent_count += 1
        telemetry_health.append({
            **spec,
            "status": ch_status,
            "last_seen": latest_channel_ts.get(spec["id"], ""),
        })

    # Build ATT&CK heatmap matrix
    heatmap: list[dict[str, Any]] = []
    covered_cells = 0
    total_cells = 0
    for tactic, items in ATTACK_HEATMAP_CATALOG.items():
        cells = []
        for tid, tname in items:
            total_cells += 1
            info = technique_stats.get(tid)
            if info and info["tested_passing"] > 0:
                cov = "tested_covered"
                covered_cells += 1
            elif info:
                cov = "untested_covered"
                covered_cells += 1
            else:
                cov = "gap"
            cells.append({
                "technique_id": tid,
                "name": tname,
                "coverage": cov,
                "rule_count": info["total_rules"] if info else 0,
                "tested_passing": info["tested_passing"] if info else 0,
                "fp_reports": info["fp_reports"] if info else 0,
                "rules": info["rules"] if info else [],
            })
        heatmap.append({"tactic": tactic, "techniques": cells})

    return {
        "summary": {
            "total_rules": len(rule_health),
            "healthy_rules": sum(1 for r in rule_health if r["health_status"] == "healthy"),
            "failing_rules": failing_count,
            "needs_tuning_rules": sum(1 for r in rule_health if r["health_status"] == "needs_tuning"),
            "tested_coverage_pct": round((len(tested_techniques) / max(1, len(technique_stats))) * 100, 1),
            "matrix_coverage_pct": round((covered_cells / max(1, total_cells)) * 100, 1),
            "silent_channels": silent_count,
        },
        "rules": rule_health,
        "telemetry_channels": telemetry_health,
        "heatmap": heatmap,
    }


def historical_replay_rule(
    raw_yaml: str,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Re-evaluate historical event records against a Sigma rule draft."""
    val = validate_sigma_yaml(raw_yaml)
    if not val["valid"] or not val["parsed"]:
        raise ValueError("; ".join(val["errors"]))

    rule = val["parsed"]
    detection = rule["detection"]
    matched: list[dict[str, Any]] = []
    evaluated = 0

    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            continue
        evaluated += 1
        raw_ev = rec.get("raw_event")
        fields: dict[str, Any] = {**(raw_ev if isinstance(raw_ev, dict) else {}), **rec}
        if evaluate_detection_block(detection, fields):
            matched.append({
                "index": idx,
                "timestamp": rec.get("timestamp") or rec.get("TimeCreated") or "",
                "hostname": rec.get("hostname") or rec.get("Computer") or "",
                "username": rec.get("username") or rec.get("User") or "",
                "summary": (
                    rec.get("CommandLine")
                    or rec.get("ScriptBlockText")
                    or rec.get("Image")
                    or rec.get("TargetImage")
                    or rec.get("rule_name")
                    or "Matched event"
                ),
            })

    return {
        "rule_id": str(rule.get("id", "")),
        "title": str(rule.get("title", "")),
        "level": str(rule.get("level", "medium")),
        "evaluated_records": evaluated,
        "matched_count": len(matched),
        "hit_rate_pct": round((len(matched) / max(1, evaluated)) * 100, 2),
        "matches": matched[:100],
    }
