"""Unified SQLite platform store for case workflows, detection studio, lab runs, integrations, and RBAC."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from werkzeug.security import generate_password_hash


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


VALID_CASE_STATUSES = ("open", "investigating", "resolved", "closed")
VALID_ALERT_FEEDBACK = ("true_positive", "false_positive", "benign_positive", "needs_tuning")
VALID_ROLES = ("admin", "lead_analyst", "analyst", "viewer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "read", "investigate", "triage", "playbook_dry_run", "playbook_live",
        "rules_edit", "integrations_manage", "admin_manage", "export",
    },
    "lead_analyst": {
        "read", "investigate", "triage", "playbook_dry_run", "playbook_live",
        "rules_edit", "integrations_manage", "export",
    },
    "analyst": {
        "read", "investigate", "triage", "playbook_dry_run", "rules_edit", "export",
    },
    "viewer": {"read"},
}

DEFAULT_WORKSPACES: list[dict[str, str]] = [
    {"name": "default", "description": "Primary enterprise SOC triage workspace"},
    {"name": "threat-hunt", "description": "Proactive threat hunting and adversary emulation"},
    {"name": "detection-lab", "description": "Sigma engineering and correlation benchmarks"},
]

DEFAULT_DATA_SOURCES: list[dict[str, Any]] = [
    {
        "id": "src-windows-evtx",
        "name": "Windows Event Logs & Sysmon",
        "source_type": "windows_event_log",
        "endpoint": "local://winlogbeat-sysmon",
        "index_pattern": "winlogbeat-*",
        "enabled": True,
        "status": "healthy",
        "last_sync_at": "2026-12-01T00:00:00+00:00",
        "last_error": "",
        "config": {"channels": ["Microsoft-Windows-Sysmon/Operational", "Security", "Microsoft-Windows-PowerShell/Operational"]},
    },
    {
        "id": "src-linux-auditd",
        "name": "Linux Auditd Telemetry",
        "source_type": "linux_auditd",
        "endpoint": "local://auditbeat-linux",
        "index_pattern": "auditbeat-*",
        "enabled": True,
        "status": "configured",
        "last_sync_at": "",
        "last_error": "",
        "config": {"record_types": ["EXECVE", "SYSCALL", "USER_AUTH", "PROCTITLE"]},
    },
    {
        "id": "src-zeek-net",
        "name": "Zeek Network Sensor",
        "source_type": "zeek",
        "endpoint": "local://filebeat-zeek",
        "index_pattern": "zeek-*",
        "enabled": True,
        "status": "healthy",
        "last_sync_at": "2026-12-01T00:00:00+00:00",
        "last_error": "",
        "config": {"logs": ["conn.log", "dns.log", "http.log", "smb_files.log"]},
    },
    {
        "id": "src-suricata-ids",
        "name": "Suricata NIDS (EVE JSON)",
        "source_type": "suricata",
        "endpoint": "local://suricata-eve",
        "index_pattern": "suricata-*",
        "enabled": True,
        "status": "configured",
        "last_sync_at": "",
        "last_error": "",
        "config": {"event_types": ["alert", "dns", "tls", "http"]},
    },
    {
        "id": "src-elasticsearch",
        "name": "Elasticsearch / OpenSearch SIEM",
        "source_type": "elasticsearch",
        "endpoint": "https://siem.example.local:9200",
        "index_pattern": "winlogbeat-*",
        "enabled": False,
        "status": "standby",
        "last_sync_at": "",
        "last_error": "",
        "config": {"time_field": "event.ingested", "id_field": "event.id", "page_size": 500},
    },
]

DEFAULT_IOCS: list[dict[str, Any]] = [
    {
        "id": "ioc-1",
        "indicator": "198.51.100.42",
        "ioc_type": "ip",
        "threat_level": "critical",
        "tags": ["T1105", "c2", "apt-staging"],
        "source": "AEGIS Threat Intel Feed",
        "description": "Simulated external payload staging & C2 listener IP observed in certutil ingress chain.",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "ioc-2",
        "indicator": "203.0.113.77",
        "ioc_type": "ip",
        "threat_level": "high",
        "tags": ["T1071.001", "cobalt-strike"],
        "source": "AEGIS Threat Intel Feed",
        "description": "Simulated adversary C2 beacon destination referenced in network connection telemetry.",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "ioc-3",
        "indicator": "mimikatz",
        "ioc_type": "process",
        "threat_level": "critical",
        "tags": ["T1003.001", "credential-dumping"],
        "source": "MITRE ATT&CK Software S0002",
        "description": "Known LSASS credential harvesting framework.",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "ioc-4",
        "indicator": "procdump64.exe",
        "ioc_type": "process",
        "threat_level": "high",
        "tags": ["T1003.001", "lolbin-lsass"],
        "source": "OTRF Security Datasets",
        "description": "Sysinternals ProcDump frequently abused to capture LSASS minidumps.",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "ioc-5",
        "indicator": "comsvcs.dll",
        "ioc_type": "module",
        "threat_level": "high",
        "tags": ["T1003.001", "T1218.011"],
        "source": "LOLBAS Project",
        "description": "MiniDump export in comsvcs.dll abused via rundll32 for stealth LSASS memory extraction.",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
]

DEFAULT_WEBHOOKS: list[dict[str, Any]] = [
    {
        "id": "wh-jira-default",
        "name": "SOC Jira Escalation Queue",
        "target_type": "jira",
        "url": "https://jira.example.invalid/rest/api/3/issue",
        "enabled": False,
        "last_status": "standby",
        "last_delivery_at": "",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "wh-servicenow-default",
        "name": "ServiceNow SIR Incident Sync",
        "target_type": "servicenow",
        "url": "https://servicenow.example.invalid/api/now/table/incident",
        "enabled": False,
        "last_status": "standby",
        "last_delivery_at": "",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "wh-vantage-default",
        "name": "VANTAGE Telemetry Adapter (v1)",
        "target_type": "vantage",
        "url": "https://vantage.example.invalid/v1/ingests/aegis",
        "enabled": False,
        "last_status": "standby",
        "last_delivery_at": "",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
    {
        "id": "wh-revenant-default",
        "name": "REVENANT DFIR Adapter (v1)",
        "target_type": "revenant",
        "url": "https://revenant.example.invalid/v1/cases",
        "enabled": False,
        "last_status": "standby",
        "last_delivery_at": "",
        "created_at": "2026-11-01T00:00:00+00:00",
    },
]

DEFAULT_SETTINGS: dict[str, Any] = {
    "storage_backend": "sqlite",
    "postgres_dsn": "",
    "retention_days": 90,
    "scheduled_import_enabled": False,
    "scheduled_import_interval_min": 15,
    "auto_refresh_seconds": 30,
    "active_workspace": "default",
}


PLATFORM_SCHEMA = """
CREATE TABLE IF NOT EXISTS case_workflows (
    case_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'open',
    assigned_analyst TEXT NOT NULL DEFAULT '',
    resolution_reason TEXT NOT NULL DEFAULT '',
    workspace TEXT NOT NULL DEFAULT 'default',
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_feedback (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    classification TEXT NOT NULL,
    analyst TEXT NOT NULL,
    comment TEXT NOT NULL,
    tuning_decision TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_versions (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    yaml_content TEXT NOT NULL,
    status TEXT NOT NULL,
    author TEXT NOT NULL,
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS correlation_experiments (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    config_json TEXT NOT NULL,
    results_json TEXT NOT NULL,
    actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS simulator_attempts (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    participant TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    root_seconds REAL NOT NULL,
    total_seconds REAL NOT NULL,
    accuracy REAL NOT NULL,
    details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS response_history (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    playbook_filename TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    approved_by TEXT NOT NULL,
    status TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    plan_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS data_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    index_pattern TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    status TEXT NOT NULL,
    last_sync_at TEXT NOT NULL,
    last_error TEXT NOT NULL,
    config_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ioc_indicators (
    id TEXT PRIMARY KEY,
    indicator TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    threat_level TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    source TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    last_status TEXT NOT NULL,
    last_delivery_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users_rbac (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    display_name TEXT NOT NULL,
    workspace TEXT NOT NULL DEFAULT 'default',
    password_hash TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workspaces (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
"""


class PlatformStore:
    """Persistent operational state extending CaseStore across all SOC modules."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path or os.environ.get("AEGIS_DB", "reports/workbench.sqlite3"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.executescript(PLATFORM_SCHEMA)

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    # ── Case Workflows ────────────────────────────────────────────────────

    def get_workflow(self, case_id: str) -> dict[str, Any]:
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM case_workflows WHERE case_id=?", (case_id,)).fetchone()
        if row:
            return dict(row)
        return {
            "case_id": case_id,
            "status": "open",
            "assigned_analyst": "",
            "resolution_reason": "",
            "workspace": "default",
            "updated_at": "",
            "updated_by": "",
        }

    def all_workflows(self) -> dict[str, dict[str, Any]]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM case_workflows").fetchall()
        return {r["case_id"]: dict(r) for r in rows}

    def update_workflow(
        self,
        case_id: str,
        *,
        status: str | None = None,
        assigned_analyst: str | None = None,
        resolution_reason: str | None = None,
        workspace: str | None = None,
        actor: str = "analyst",
    ) -> dict[str, Any]:
        cur = self.get_workflow(case_id)
        new_status = (status if status is not None else cur["status"]).strip().lower()
        if new_status not in VALID_CASE_STATUSES:
            raise ValueError(f"Status must be one of: {', '.join(VALID_CASE_STATUSES)}")
        new_analyst = (assigned_analyst if assigned_analyst is not None else cur["assigned_analyst"]).strip()
        new_reason = (resolution_reason if resolution_reason is not None else cur["resolution_reason"]).strip()
        new_ws = (workspace if workspace is not None else cur["workspace"]).strip() or "default"
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                """INSERT INTO case_workflows VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(case_id) DO UPDATE SET
                   status=excluded.status, assigned_analyst=excluded.assigned_analyst,
                   resolution_reason=excluded.resolution_reason, workspace=excluded.workspace,
                   updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                (case_id, new_status, new_analyst, new_reason, new_ws, now, actor),
            )
        self.add_notification(
            kind="case_update",
            severity="medium" if new_status in ("open", "investigating") else "info",
            title=f"Case {case_id[:10]} updated -> {new_status.upper()}",
            message=f"Assignee: {new_analyst or 'Unassigned'}" + (f" · {new_reason}" if new_reason else ""),
            resource_id=case_id,
            actor=actor,
        )
        return self.get_workflow(case_id)

    # ── Notifications ─────────────────────────────────────────────────────

    def list_notifications(self, limit: int = 50) -> list[dict[str, Any]]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def add_notification(
        self,
        *,
        kind: str,
        severity: str,
        title: str,
        message: str,
        resource_id: str = "",
        actor: str = "system",
    ) -> dict[str, Any]:
        nid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO notifications VALUES (?,?,?,?,?,?,?,?,?)",
                (nid, now, kind, severity, title[:180], message[:1000], resource_id, 0, actor),
            )
        return {
            "id": nid,
            "created_at": now,
            "kind": kind,
            "severity": severity,
            "title": title[:180],
            "message": message[:1000],
            "resource_id": resource_id,
            "is_read": 0,
            "actor": actor,
        }

    def mark_notifications_read(self, notification_id: str | None = None) -> int:
        with closing(self.connect()) as db, db:
            if notification_id:
                cur = db.execute("UPDATE notifications SET is_read=1 WHERE id=?", (notification_id,))
            else:
                cur = db.execute("UPDATE notifications SET is_read=1 WHERE is_read=0")
            return cur.rowcount

    # ── Alert False-Positive Feedback ─────────────────────────────────────

    def add_alert_feedback(
        self,
        *,
        alert_id: str,
        case_id: str,
        rule_id: str,
        classification: str,
        analyst: str,
        comment: str = "",
        tuning_decision: str = "",
    ) -> dict[str, Any]:
        cls_norm = classification.strip().lower()
        if cls_norm not in VALID_ALERT_FEEDBACK:
            raise ValueError(f"Classification must be one of: {', '.join(VALID_ALERT_FEEDBACK)}")
        fid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO alert_feedback VALUES (?,?,?,?,?,?,?,?,?)",
                (fid, alert_id, case_id, rule_id, cls_norm, analyst, comment.strip()[:2000], tuning_decision.strip()[:1000], now),
            )
        return {
            "id": fid,
            "alert_id": alert_id,
            "case_id": case_id,
            "rule_id": rule_id,
            "classification": cls_norm,
            "analyst": analyst,
            "comment": comment.strip(),
            "tuning_decision": tuning_decision.strip(),
            "created_at": now,
        }

    def list_alert_feedback(self, rule_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM alert_feedback"
        args: list[Any] = []
        if rule_id:
            query += " WHERE rule_id=?"
            args.append(rule_id)
        with closing(self.connect()) as db:
            rows = db.execute(query + " ORDER BY created_at DESC LIMIT 500", args).fetchall()
        return [dict(r) for r in rows]

    # ── Rule Studio Versions & Drafts ─────────────────────────────────────

    def save_rule_version(
        self,
        *,
        rule_id: str,
        title: str,
        rel_path: str,
        yaml_content: str,
        status: str = "experimental",
        author: str = "analyst",
        comment: str = "",
    ) -> dict[str, Any]:
        vid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            row = db.execute("SELECT COALESCE(MAX(version_number), 0) FROM rule_versions WHERE rule_id=?", (rule_id,)).fetchone()
            ver = int(row[0]) + 1
            db.execute(
                "INSERT INTO rule_versions VALUES (?,?,?,?,?,?,?,?,?,?)",
                (vid, rule_id, title, rel_path, ver, yaml_content, status, author, comment, now),
            )
        return {
            "id": vid,
            "rule_id": rule_id,
            "title": title,
            "rel_path": rel_path,
            "version_number": ver,
            "yaml_content": yaml_content,
            "status": status,
            "author": author,
            "comment": comment,
            "created_at": now,
        }

    def list_rule_versions(self, rule_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM rule_versions"
        args: list[Any] = []
        if rule_id:
            query += " WHERE rule_id=?"
            args.append(rule_id)
        with closing(self.connect()) as db:
            rows = db.execute(query + " ORDER BY version_number DESC, created_at DESC", args).fetchall()
        return [dict(r) for r in rows]

    # ── Response History ──────────────────────────────────────────────────

    def record_response(
        self,
        *,
        actor: str,
        playbook_filename: str,
        incident_id: str,
        dry_run: bool,
        approved_by: str | None,
        status: str,
        targets: dict[str, Any],
        plan: dict[str, Any],
    ) -> dict[str, Any]:
        rid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO response_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    rid,
                    now,
                    actor,
                    playbook_filename,
                    incident_id or "",
                    1 if dry_run else 0,
                    approved_by or "",
                    status,
                    json.dumps(targets),
                    json.dumps(plan),
                ),
            )
        return {
            "id": rid,
            "created_at": now,
            "actor": actor,
            "playbook_filename": playbook_filename,
            "incident_id": incident_id or "",
            "dry_run": dry_run,
            "approved_by": approved_by or "",
            "status": status,
            "targets": targets,
            "plan": plan,
        }

    def list_response_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM response_history ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["dry_run"] = bool(item["dry_run"])
            item["targets"] = json.loads(item.pop("targets_json"))
            item["plan"] = json.loads(item.pop("plan_json"))
            result.append(item)
        return result

    # ── Correlation Experiments ───────────────────────────────────────────

    def save_experiment(
        self,
        *,
        dataset_name: str,
        config: dict[str, Any],
        results: dict[str, Any],
        actor: str,
    ) -> dict[str, Any]:
        eid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO correlation_experiments VALUES (?,?,?,?,?,?)",
                (eid, now, dataset_name, json.dumps(config), json.dumps(results), actor),
            )
        return {"id": eid, "created_at": now, "dataset_name": dataset_name, "config": config, "results": results, "actor": actor}

    def list_experiments(self, limit: int = 30) -> list[dict[str, Any]]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM correlation_experiments ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "dataset_name": r["dataset_name"],
                "config": json.loads(r["config_json"]),
                "results": json.loads(r["results_json"]),
                "actor": r["actor"],
            }
            for r in rows
        ]

    # ── Analyst Simulator ─────────────────────────────────────────────────

    def save_simulator_attempt(
        self,
        *,
        participant: str,
        scenario_id: str,
        mode: str,
        started_at: str,
        root_seconds: float,
        total_seconds: float,
        accuracy: float,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        aid = uuid.uuid4().hex[:16]
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO simulator_attempts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (aid, now, participant, scenario_id, mode, started_at, now, root_seconds, total_seconds, accuracy, json.dumps(details)),
            )
        return {
            "id": aid,
            "created_at": now,
            "participant": participant,
            "scenario_id": scenario_id,
            "mode": mode,
            "started_at": started_at,
            "submitted_at": now,
            "root_seconds": root_seconds,
            "total_seconds": total_seconds,
            "accuracy": accuracy,
            "details": details,
        }

    def list_simulator_attempts(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM simulator_attempts ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                **dict(r),
                "details": json.loads(r["details_json"]),
            }
            for r in rows
        ]

    # ── Integrations: Data Sources, IOCs, Webhooks ────────────────────────

    def list_data_sources(self) -> list[dict[str, Any]]:
        by_id = {d["id"]: dict(d) for d in DEFAULT_DATA_SOURCES}
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM data_sources").fetchall()
        for r in rows:
            item = dict(r)
            item["enabled"] = bool(item["enabled"])
            item["config"] = json.loads(item.pop("config_json"))
            by_id[item["id"]] = item
        return list(by_id.values())

    def upsert_data_source(
        self,
        *,
        source_id: str | None = None,
        name: str,
        source_type: str,
        endpoint: str,
        index_pattern: str = "*",
        enabled: bool = True,
        status: str = "configured",
        last_sync_at: str = "",
        last_error: str = "",
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sid = source_id or f"src-{uuid.uuid4().hex[:10]}"
        with closing(self.connect()) as db, db:
            db.execute(
                """INSERT INTO data_sources VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                   name=excluded.name, source_type=excluded.source_type, endpoint=excluded.endpoint,
                   index_pattern=excluded.index_pattern, enabled=excluded.enabled, status=excluded.status,
                   last_sync_at=excluded.last_sync_at, last_error=excluded.last_error, config_json=excluded.config_json""",
                (sid, name, source_type, endpoint, index_pattern, 1 if enabled else 0, status, last_sync_at, last_error, json.dumps(config or {})),
            )
        if status == "error" and last_error:
            self.add_notification(
                kind="connector_failure",
                severity="high",
                title=f"Connector error: {name}",
                message=last_error,
                resource_id=sid,
                actor="system",
            )
        return next(d for d in self.list_data_sources() if d["id"] == sid)

    def list_iocs(self) -> list[dict[str, Any]]:
        by_key = {(i["ioc_type"], i["indicator"].lower()): dict(i) for i in DEFAULT_IOCS}
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM ioc_indicators ORDER BY created_at DESC").fetchall()
        for r in rows:
            item = dict(r)
            item["tags"] = json.loads(item.pop("tags_json"))
            by_key[(item["ioc_type"], item["indicator"].lower())] = item
        return list(by_key.values())

    def add_ioc(
        self,
        *,
        indicator: str,
        ioc_type: str,
        threat_level: str = "high",
        tags: list[str] | None = None,
        source: str = "Analyst Entry",
        description: str = "",
    ) -> dict[str, Any]:
        if not indicator.strip():
            raise ValueError("Indicator value is required")
        iid = f"ioc-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        clean_tags = [t.strip() for t in (tags or []) if t.strip()]
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO ioc_indicators VALUES (?,?,?,?,?,?,?,?)",
                (iid, indicator.strip(), ioc_type.strip().lower(), threat_level.strip().lower(), json.dumps(clean_tags), source, description, now),
            )
        return {
            "id": iid,
            "indicator": indicator.strip(),
            "ioc_type": ioc_type.strip().lower(),
            "threat_level": threat_level.strip().lower(),
            "tags": clean_tags,
            "source": source,
            "description": description,
            "created_at": now,
        }

    def list_webhooks(self) -> list[dict[str, Any]]:
        by_id = {w["id"]: dict(w) for w in DEFAULT_WEBHOOKS}
        with closing(self.connect()) as db:
            rows = db.execute("SELECT * FROM webhooks").fetchall()
        for r in rows:
            item = dict(r)
            item["enabled"] = bool(item["enabled"])
            by_id[item["id"]] = item
        return list(by_id.values())

    def upsert_webhook(
        self,
        *,
        webhook_id: str | None = None,
        name: str,
        target_type: str,
        url: str,
        enabled: bool = True,
        last_status: str = "configured",
        last_delivery_at: str = "",
    ) -> dict[str, Any]:
        wid = webhook_id or f"wh-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                """INSERT INTO webhooks VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                   name=excluded.name, target_type=excluded.target_type, url=excluded.url,
                   enabled=excluded.enabled, last_status=excluded.last_status,
                   last_delivery_at=excluded.last_delivery_at""",
                (wid, name, target_type, url, 1 if enabled else 0, last_status, last_delivery_at, now),
            )
        return next(w for w in self.list_webhooks() if w["id"] == wid)

    # ── Users, RBAC, Workspaces & Settings ────────────────────────────────

    def list_users(self) -> list[dict[str, Any]]:
        defaults = {
            "local-analyst": {
                "username": "local-analyst",
                "role": "admin",
                "display_name": "Local Workstation Analyst",
                "workspace": "default",
                "active": True,
                "created_at": "2026-11-01T00:00:00+00:00",
            },
            "tier1-triage": {
                "username": "tier1-triage",
                "role": "analyst",
                "display_name": "SOC Tier-1 Analyst",
                "workspace": "default",
                "active": True,
                "created_at": "2026-11-01T00:00:00+00:00",
            },
            "exec-viewer": {
                "username": "exec-viewer",
                "role": "viewer",
                "display_name": "Read-Only Reviewer",
                "workspace": "default",
                "active": True,
                "created_at": "2026-11-01T00:00:00+00:00",
            },
        }
        with closing(self.connect()) as db:
            rows = db.execute("SELECT username, role, display_name, workspace, active, created_at FROM users_rbac").fetchall()
        for r in rows:
            defaults[r["username"]] = {**dict(r), "active": bool(r["active"])}
        return list(defaults.values())

    def upsert_user(
        self,
        *,
        username: str,
        role: str,
        display_name: str = "",
        workspace: str = "default",
        password: str | None = None,
        active: bool = True,
    ) -> dict[str, Any]:
        uname = username.strip()
        if not uname or ":" in uname:
            raise ValueError("Supply a valid username without colons.")
        rname = role.strip().lower()
        if rname not in VALID_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}")
        if uname == "local-analyst" and rname != "admin":
            raise ValueError("Built-in local-analyst operator retains admin privileges.")
        pw_hash = generate_password_hash(password) if password else ""
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                """INSERT INTO users_rbac VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(username) DO UPDATE SET
                   role=excluded.role, display_name=excluded.display_name,
                   workspace=excluded.workspace, active=excluded.active""",
                (uname, rname, display_name or uname, workspace or "default", pw_hash, 1 if active else 0, now),
            )
        return next(u for u in self.list_users() if u["username"] == uname)

    def get_role(self, username: str) -> str:
        for u in self.list_users():
            if u["username"] == username and u.get("active", True):
                return str(u["role"])
        return "analyst"

    def has_permission(self, username: str, permission: str, role_override: str | None = None) -> bool:
        role = role_override if role_override in VALID_ROLES else self.get_role(username)
        return permission in ROLE_PERMISSIONS.get(role, set())

    def list_workspaces(self) -> list[dict[str, Any]]:
        by_name = {w["name"]: dict(w) for w in DEFAULT_WORKSPACES}
        with closing(self.connect()) as db:
            rows = db.execute("SELECT name, description, created_at, created_by FROM workspaces").fetchall()
        for r in rows:
            by_name[r["name"]] = dict(r)
        return list(by_name.values())

    def create_workspace(self, name: str, description: str, actor: str) -> dict[str, Any]:
        clean = name.strip().lower().replace(" ", "-")
        if not clean:
            raise ValueError("Workspace name is required")
        now = _utc_now()
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO workspaces VALUES (?,?,?,?)",
                (clean, description.strip()[:500], now, actor),
            )
        return {"name": clean, "description": description.strip(), "created_at": now, "created_by": actor}

    def get_settings(self) -> dict[str, Any]:
        cfg = dict(DEFAULT_SETTINGS)
        with closing(self.connect()) as db:
            rows = db.execute("SELECT key, value_json FROM platform_settings").fetchall()
        for r in rows:
            cfg[r["key"]] = json.loads(r["value_json"])
        return cfg

    def update_settings(self, updates: dict[str, Any], actor: str) -> dict[str, Any]:
        now = _utc_now()
        current = self.get_settings()
        with closing(self.connect()) as db, db:
            for k, v in updates.items():
                if k in DEFAULT_SETTINGS:
                    if k == "retention_days":
                        v = max(1, min(3650, int(v)))
                    elif k == "scheduled_import_interval_min":
                        v = max(1, min(1440, int(v)))
                    elif k == "auto_refresh_seconds":
                        v = max(5, min(600, int(v)))
                    db.execute(
                        "INSERT OR REPLACE INTO platform_settings VALUES (?,?,?,?)",
                        (k, json.dumps(v), now, actor),
                    )
                    current[k] = v
        return current

    def enforce_retention(self, *, days: int | None = None, dry_run: bool = True) -> dict[str, Any]:
        cutoff_days = days if days is not None else int(self.get_settings().get("retention_days", 90))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=cutoff_days)).isoformat()
        targets = {
            "notifications": "created_at",
            "correlation_experiments": "created_at",
            "simulator_attempts": "created_at",
            "response_history": "created_at",
        }
        counts: dict[str, int] = {}
        with closing(self.connect()) as db, db:
            for table, col in targets.items():
                cnt = int(db.execute(f"SELECT COUNT(*) FROM {table} WHERE {col} < ?", (cutoff,)).fetchone()[0])
                counts[table] = cnt
                if not dry_run and cnt:
                    db.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,))
        return {"cutoff": cutoff, "retention_days": cutoff_days, "dry_run": dry_run, "affected_rows": counts}

    def export_backup(self) -> dict[str, Any]:
        tables = (
            "case_workflows", "alert_feedback", "rule_versions", "notifications",
            "correlation_experiments", "simulator_attempts", "response_history",
            "data_sources", "ioc_indicators", "webhooks", "users_rbac", "workspaces", "platform_settings",
        )
        dump: dict[str, Any] = {"schema_version": 1, "exported_at": _utc_now(), "tables": {}}
        with closing(self.connect()) as db:
            for tbl in tables:
                dump["tables"][tbl] = [dict(r) for r in db.execute(f"SELECT * FROM {tbl}").fetchall()]
            if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='cases'").fetchone():
                dump["tables"]["cases"] = [dict(r) for r in db.execute("SELECT * FROM cases").fetchall()]
                dump["tables"]["notes"] = [dict(r) for r in db.execute("SELECT * FROM notes").fetchall()]
        return dump

    def restore_backup(self, backup: dict[str, Any], *, actor: str = "admin") -> dict[str, Any]:
        if not isinstance(backup, dict) or backup.get("schema_version") != 1 or not isinstance(backup.get("tables"), dict):
            raise ValueError("Invalid AEGIS backup snapshot structure")
        restored: dict[str, int] = {}
        tables = backup["tables"]
        with closing(self.connect()) as db, db:
            for tbl in (
                "case_workflows", "alert_feedback", "rule_versions", "notifications",
                "correlation_experiments", "simulator_attempts", "response_history",
                "data_sources", "ioc_indicators", "webhooks", "users_rbac", "workspaces", "platform_settings",
            ):
                rows = tables.get(tbl)
                if not isinstance(rows, list):
                    continue
                count = 0
                for row in rows:
                    if not isinstance(row, dict) or not row:
                        continue
                    cols = sorted(row.keys())
                    placeholders = ",".join("?" for _ in cols)
                    col_list = ",".join(cols)
                    db.execute(f"INSERT OR REPLACE INTO {tbl} ({col_list}) VALUES ({placeholders})", [row[c] for c in cols])
                    count += 1
                restored[tbl] = count
        self.add_notification(
            kind="backup_restore",
            severity="info",
            title="Platform backup restored",
            message=f"Restored {sum(restored.values())} configuration/workflow record(s).",
            actor=actor,
        )
        return {"status": "restored", "counts": restored}
