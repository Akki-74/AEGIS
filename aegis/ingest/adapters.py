"""Multi-source telemetry normalization adapters and external ticketing/platform contracts."""

from __future__ import annotations

import hashlib
import json
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

from aegis.cases import redacted_summary
from aegis.ingest.search import _RefuseRedirect


def _iso_from_any(value: Any) -> str:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    if isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def _stable_id(prefix: str, row: dict[str, Any]) -> str:
    digest = hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return f"{prefix}-{digest}"


def adapt_linux_auditd(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize Linux Auditd JSON records (auditbeat / audisp-json) into AEGIS alert format."""
    out: list[dict[str, Any]] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        cmd = str(row.get("proctitle") or row.get("cmdline") or row.get("exe") or row.get("comm") or "").strip()
        exe = str(row.get("exe") or row.get("comm") or "auditd_process")
        hostname = str(row.get("hostname") or row.get("node") or row.get("host", {}).get("name") or "linux-endpoint")
        username = str(row.get("username") or row.get("auid") or row.get("uid") or "root")
        rec_type = str(row.get("type") or row.get("event_type") or "SYSCALL").upper()

        tech, tactic, sev, rname = "T1059.004", "execution", "medium", f"Linux Auditd {rec_type}: {exe}"
        low_cmd = cmd.lower()
        if "sudo" in low_cmd or rec_type == "USER_AUTH":
            tech, tactic, sev, rname = "T1548.003", "privilege_escalation", "high", "Linux Sudo / Privilege Escalation Activity"
        elif "/etc/shadow" in low_cmd or "/etc/passwd" in low_cmd:
            tech, tactic, sev, rname = "T1003.008", "credential_access", "critical", "Linux /etc/shadow Credential Access"
        elif "curl " in low_cmd or "wget " in low_cmd:
            tech, tactic, sev, rname = "T1105", "command_and_control", "high", "Linux Ingress Tool Transfer via curl/wget"
        elif "ssh" in low_cmd:
            tech, tactic, sev, rname = "T1021.004", "lateral_movement", "medium", "Linux SSH Lateral Movement Activity"

        pid = str(row.get("pid") or _stable_id("pid", row))
        ppid = str(row.get("ppid") or "")
        out.append({
            "source_record_id": str(row.get("source_record_id") or row.get("serial") or _stable_id("auditd", row)),
            "timestamp": _iso_from_any(row.get("timestamp") or row.get("@timestamp") or row.get("time")),
            "hostname": hostname,
            "username": username,
            "rule_id": f"aegis-linux-{rec_type.lower()}",
            "rule_name": rname,
            "mitre_technique": tech,
            "mitre_tactic": tactic,
            "severity": sev,
            "process_guid": f"linux-pid-{pid}",
            "parent_process_guid": f"linux-pid-{ppid}" if ppid else "",
            "source_ip": str(row.get("addr") or row.get("src_ip") or ""),
            "dest_ip": str(row.get("dest_ip") or ""),
            "raw_event": {**row, "channel": "linux-auditd", "event_id": rec_type, "CommandLine": cmd, "Image": exe},
        })
    return out


def adapt_zeek(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize Zeek JSON logs (conn.log, dns.log, http.log) into AEGIS alert format."""
    out: list[dict[str, Any]] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        src_ip = str(row.get("id.orig_h") or row.get("src_ip") or row.get("source_ip") or "")
        dst_ip = str(row.get("id.resp_h") or row.get("dest_ip") or row.get("destination_ip") or "")
        dst_port = int(row.get("id.resp_p") or row.get("dest_port") or 0)
        proto = str(row.get("proto") or row.get("service") or "tcp").lower()
        hostname = str(row.get("hostname") or row.get("sensor") or f"zeek-{src_ip or 'sensor'}")

        if row.get("query"):
            tech, tactic, sev = "T1071.004", "command_and_control", "medium"
            rname = f"Zeek DNS Query: {row['query']}"
        elif dst_port in (445, 135, 3389, 5985, 5986) or proto in ("smb", "dce_rpc", "krb5"):
            tech, tactic, sev = "T1021.002", "lateral_movement", "high"
            rname = f"Zeek SMB/RPC Lateral Session ({src_ip} -> {dst_ip}:{dst_port})"
        else:
            tech, tactic, sev = "T1071.001", "command_and_control", "medium"
            rname = f"Zeek Network Flow {proto.upper()} ({src_ip} -> {dst_ip}:{dst_port})"

        out.append({
            "source_record_id": str(row.get("uid") or row.get("source_record_id") or _stable_id("zeek", row)),
            "timestamp": _iso_from_any(row.get("ts") or row.get("timestamp") or row.get("@timestamp")),
            "hostname": hostname,
            "username": str(row.get("username") or "network-flow"),
            "rule_id": f"aegis-zeek-{proto}",
            "rule_name": rname,
            "mitre_technique": tech,
            "mitre_tactic": tactic,
            "severity": sev,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "network_session_id": str(row.get("uid") or ""),
            "raw_event": {**row, "channel": "zeek", "event_id": "conn"},
        })
    return out


def adapt_suricata(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize Suricata EVE JSON records into AEGIS alert format."""
    sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
    out: list[dict[str, Any]] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        raw_alert = row.get("alert")
        alert_obj: dict[str, Any] = raw_alert if isinstance(raw_alert, dict) else {}
        sig = str(alert_obj.get("signature") or row.get("signature") or "Suricata IDS Alert")
        cat = str(alert_obj.get("category") or "Network Intrusion")
        suri_sev = int(alert_obj.get("severity") or 2)
        sev = sev_map.get(suri_sev, "medium")

        low_sig = (sig + " " + cat).lower()
        if "smb" in low_sig or "lateral" in low_sig or "psexec" in low_sig:
            tech, tactic = "T1021.002", "lateral_movement"
        elif "c2" in low_sig or "trojan" in low_sig or "beacon" in low_sig or "cobalt" in low_sig:
            tech, tactic = "T1071.001", "command_and_control"
        elif "scan" in low_sig or "recon" in low_sig:
            tech, tactic = "T1046", "discovery"
        else:
            tech, tactic = "T1190", "initial_access"

        src_ip = str(row.get("src_ip") or row.get("source_ip") or "")
        dst_ip = str(row.get("dest_ip") or row.get("destination_ip") or "")
        out.append({
            "source_record_id": str(row.get("flow_id") or row.get("source_record_id") or _stable_id("suri", row)),
            "timestamp": _iso_from_any(row.get("timestamp") or row.get("@timestamp")),
            "hostname": str(row.get("host") or row.get("hostname") or f"suricata-{dst_ip or src_ip or 'sensor'}"),
            "username": str(row.get("username") or "nids-sensor"),
            "rule_id": f"suricata-sid-{alert_obj.get('signature_id', '0')}",
            "rule_name": sig,
            "mitre_technique": tech,
            "mitre_tactic": tactic,
            "severity": sev,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "network_session_id": str(row.get("flow_id") or ""),
            "raw_event": {**row, "channel": "suricata", "event_id": "alert"},
        })
    return out


def normalize_multi_source(source_type: str, records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    """Adapt telemetry records from supported integrations into AEGIS replay records and input_kind."""
    stype = source_type.strip().lower()
    if stype in ("windows_event_log", "windows", "sysmon", "evtx"):
        # Detect whether records are raw EVTX/Sysmon events vs pre-normalized alerts
        sample = next((r for r in records if isinstance(r, dict)), {})
        kind = "events" if ("EventID" in sample or "winlog" in sample) and "rule_id" not in sample else "alerts"
        return records, kind
    if stype == "linux_auditd":
        return adapt_linux_auditd(records), "alerts"
    if stype == "zeek":
        return adapt_zeek(records), "alerts"
    if stype == "suricata":
        return adapt_suricata(records), "alerts"
    raise ValueError(f"Unsupported telemetry source adapter: {source_type}")


# ── Threat Intelligence Matching ────────────────────────────────────────────


def match_case_iocs(bundle: dict[str, Any], iocs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match an incident bundle against configured threat intelligence IOCs."""
    inc = bundle.get("incident", {})
    nodes = (bundle.get("graph") or {}).get("nodes", [])
    alerts = inc.get("alerts", [])

    haystacks: list[tuple[str, str]] = []
    for node in nodes:
        d = node.get("data") or node
        nid = str(d.get("id", ""))
        lbl = str(d.get("label", ""))
        haystacks.append((nid, f"{nid} {lbl}".lower()))
    for alert in alerts:
        raw = alert.get("raw_event") or {}
        blob = " ".join(
            str(x) for x in (
                alert.get("source_ip", ""),
                alert.get("dest_ip", ""),
                alert.get("hostname", ""),
                alert.get("username", ""),
                raw.get("CommandLine", ""),
                raw.get("Image", ""),
                raw.get("SourceImage", ""),
                raw.get("TargetImage", ""),
                raw.get("ScriptBlockText", ""),
            ) if x
        ).lower()
        target_node = next(
            ((n.get("data") or n).get("id") for n in nodes if alert.get("hostname", "").lower() in str((n.get("data") or n).get("id", "")).lower()),
            f"host:{alert.get('hostname', '').lower()}",
        )
        haystacks.append((target_node, blob))

    matches: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for ioc in iocs:
        ind = str(ioc.get("indicator", "")).strip().lower()
        if not ind:
            continue
        for entity_id, text in haystacks:
            if ind in text and (ioc["id"], entity_id) not in seen_pairs:
                seen_pairs.add((ioc["id"], entity_id))
                matches.append({
                    "ioc_id": ioc["id"],
                    "indicator": ioc["indicator"],
                    "ioc_type": ioc["ioc_type"],
                    "threat_level": ioc["threat_level"],
                    "tags": ioc.get("tags", []),
                    "source": ioc.get("source", ""),
                    "description": ioc.get("description", ""),
                    "matched_entity_id": entity_id,
                })
    return matches


# ── Ticketing & Platform Adapter Formatters ─────────────────────────────────


def format_jira_issue(case: dict[str, Any], *, project_key: str = "SEC") -> dict[str, Any]:
    summary = redacted_summary(case)
    cid = str(case.get("incident_id", ""))
    sev = str(summary["severity"]).upper()
    score_100 = round(float(summary["score"]) * 100, 1)
    prio = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}.get(sev, "Lowest")
    return {
        "schema": "jira.issue.v3",
        "fields": {
            "project": {"key": project_key},
            "summary": f"[AEGIS] {sev} Incident {cid[:12]} (Risk {score_100}/100)",
            "issuetype": {"name": "Security Incident"},
            "priority": {"name": prio},
            "labels": ["aegis", f"severity-{summary['severity']}", *summary["techniques"]],
            "description": (
                f"Correlated {summary['alert_count']} alerts across {summary['host_count']} hosts "
                f"and {summary['account_count']} accounts. Techniques: {', '.join(summary['techniques']) or 'None'}."
            ),
        },
    }


def format_servicenow_incident(case: dict[str, Any]) -> dict[str, Any]:
    summary = redacted_summary(case)
    cid = str(case.get("incident_id", ""))
    sev = str(summary["severity"]).lower()
    impact = {"critical": "1", "high": "1", "medium": "2", "low": "3"}.get(sev, "3")
    urgency = {"critical": "1", "high": "2", "medium": "2", "low": "3"}.get(sev, "3")
    return {
        "schema": "servicenow.incident.v1",
        "correlation_id": cid,
        "short_description": f"AEGIS {sev.upper()} Incident {cid[:12]} · {len(summary['techniques'])} ATT&CK techniques",
        "impact": impact,
        "urgency": urgency,
        "category": "Security",
        "subcategory": "Endpoint / Identity Intrusion",
        "work_notes": json.dumps(summary),
    }


def format_vantage_envelope(case: dict[str, Any]) -> dict[str, Any]:
    """Versioned VANTAGE platform integration adapter (v1 contract)."""
    return {
        "schema": "vantage.aegis.adapter.v1",
        "adapter_version": "1.0.0",
        "incident_id": case.get("incident_id"),
        "revision": case.get("revision", 1),
        "severity": case.get("severity"),
        "risk_score_100": round(float(case.get("score", 0.0)) * 100, 1),
        "summary": redacted_summary(case),
        "hosts_count": len(case.get("hosts", [])),
        "techniques": sorted(case.get("techniques", [])),
        "emitted_at": datetime.now(timezone.utc).isoformat(),
    }


def format_revenant_envelope(case: dict[str, Any]) -> dict[str, Any]:
    """Versioned REVENANT adversary emulation / DFIR verification adapter (v1 contract)."""
    return {
        "schema": "revenant.aegis.adapter.v1",
        "adapter_version": "1.0.0",
        "case_id": case.get("incident_id"),
        "emulation_validation": {
            "detected_techniques": sorted(case.get("techniques", [])),
            "detected_tactics": sorted(case.get("tactics", [])),
            "alert_count": case.get("alert_count", len(case.get("alerts", []))),
            "playbook_recommendations": case.get("playbook_recommendations", []),
        },
        "window": {"start": case.get("start_time"), "end": case.get("end_time")},
    }


def format_outbound_payload(target_type: str, case: dict[str, Any]) -> dict[str, Any]:
    ttype = target_type.strip().lower()
    if ttype == "jira":
        return format_jira_issue(case)
    if ttype == "servicenow":
        return format_servicenow_incident(case)
    if ttype == "vantage":
        return format_vantage_envelope(case)
    if ttype == "revenant":
        return format_revenant_envelope(case)
    return {"schema": "aegis.webhook.v1", "summary": redacted_summary(case), "case_id": case.get("incident_id")}


def deliver_webhook_payload(url: str, payload: dict[str, Any], *, ca_file: str | None = None) -> dict[str, Any]:
    """Deliver a JSON payload to a strict HTTPS webhook URL (refusing redirects)."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Supply an HTTPS webhook URL without credentials, query, or fragment")
    opener = build_opener(_RefuseRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    req = Request(url, body, {"Content-Type": "application/json"}, method="POST")
    with opener.open(req, timeout=10) as resp:
        return {"status_code": int(resp.status), "delivered": 200 <= int(resp.status) < 300}
