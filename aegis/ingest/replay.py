"""File adapters and deterministic normalization for AEGIS replay v1."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from aegis.correlate.schema import Alert, Severity
from aegis.correlate.creation import Creation
from aegis.eval.rule_evaluator import evaluate_detection_block

RULES = Path(__file__).resolve().parents[2] / "rules"


def read_records(path: Path | str) -> list[Any]:
    path = Path(path)
    with path.open(encoding="utf-8-sig") as stream:
        if path.suffix.lower() in {".jsonl", ".ndjson"}:
            records = []
            for line_no, line in enumerate(stream, 1):
                if line.strip():
                    try:
                        records.append(json.loads(line))
                    except ValueError as exc:
                        raise ValueError(f"Invalid JSON on line {line_no}") from exc
            return records
        value = json.load(stream)
    if isinstance(value, dict) and "records" in value:
        if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
            raise ValueError("Expected replay schema_version 1")
        value = value["records"]
    if isinstance(value, dict) and isinstance(value.get("alerts"), list):
        value = value["alerts"]
    if not isinstance(value, list):
        raise ValueError("Expected a JSON array or versioned records envelope")
    return value


def _digest(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def _field(record: dict[str, Any], key: str) -> Any:
    if key in record:
        return record[key]
    value: Any = record
    for part in key.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _text(value: Any, field: str) -> str:
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"{field} must be a string or integer")
    return str(value).strip()


def load_rules() -> list[tuple[dict[str, Any], str]]:
    rules = []
    for path in sorted(RULES.rglob("*.yml")):
        content = path.read_bytes()
        rules.append((yaml.safe_load(content), hashlib.sha256(content).hexdigest()))
    if not rules:
        raise ValueError("The AEGIS rule directory is empty or unavailable")
    return rules


def _event_fields(record: dict[str, Any]) -> dict[str, Any]:
    event_data = _field(record, "winlog.event_data") or {}
    if not isinstance(event_data, dict):
        raise ValueError("winlog.event_data must be an object")
    fields = {**event_data, **record}
    aliases = {
        "EventID": "event.code", "Channel": "winlog.channel", "Computer": "host.name",
        "User": "user.name", "ProcessGuid": "process.entity_id", "ParentProcessGuid": "process.parent.entity_id",
        "SourceIp": "source.ip", "DestinationIp": "destination.ip",
        "Image": "process.executable", "CommandLine": "process.command_line",
        "ParentImage": "process.parent.executable", "ParentCommandLine": "process.parent.command_line",
        "LogonId": "winlog.logon.id",
    }
    for dst, src in aliases.items():
        if not fields.get(dst):
            fields[dst] = _field(record, src)
    fields["EventID"] = fields.get("EventID") or _field(record, "winlog.event_id")
    if str(fields["EventID"]) in {"8", "10"} and not fields.get("SourceImage"):
        fields["SourceImage"] = _field(record, "process.executable")
    if fields.get("LogonId") is None:
        fields["LogonId"] = fields.get("TargetLogonId")
    return fields


def _channel_matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    channel = str(event.get("Channel") or "").lower()
    if not channel:
        return True
    source = rule.get("logsource", {})
    if source.get("service") == "security":
        return channel in {"security", "microsoft-windows-security-auditing"}
    if source.get("category") == "ps_script":
        return "powershell" in channel
    return "sysmon" in channel


def normalize_records(
    records: Iterable[Any], *, source: str = "file", environment: str = "default",
    input_kind: str = "alerts", rules: list[tuple[dict[str, Any], str]] | None = None,
    creations: list[Creation] | None = None,
) -> tuple[list[Alert], list[dict[str, Any]]]:
    """Normalize a batch and report rejected records by one-based position."""
    if input_kind not in {"alerts", "events"}:
        raise ValueError("input_kind must be alerts or events")
    if not isinstance(source, str) or not source.strip() or not isinstance(environment, str) or not environment.strip():
        raise ValueError("Source and environment must be nonempty strings")
    if rules is None:
        rules = load_rules() if input_kind == "events" else []
    alerts: dict[str, Alert] = {}
    rejected = []
    for number, record in enumerate(records, 1):
        try:
            if not isinstance(record, dict):
                raise ValueError("Expected an object")
            fields = _event_fields(record)
            for name in ("hostname", "username", "Computer", "User", "TargetUserName", "rule_id", "rule_name",
                         "RuleName", "mitre_technique", "mitre_tactic", "process_guid", "ProcessGUID",
                         "ProcessGuid", "SourceProcessGuid", "parent_process_guid", "ParentProcessGUID", "ParentProcessGuid"):
                if name in fields and fields[name] is not None:
                    fields[name] = _text(fields[name], name)
            for name in ("host", "user"):
                if isinstance(fields.get(name), dict):
                    _text(fields[name].get("name"), name)
                else:
                    _text(fields.get(name), name)
            if not isinstance(record.get("raw_event", {}), dict) or not isinstance(record.get("extra", {}), dict):
                raise ValueError("raw_event and extra must be objects")
            if "severity" in fields:
                fields["severity"] = _text(fields["severity"], "severity").lower()
                if fields["severity"] not in {s.value for s in Severity}:
                    raise ValueError("Unknown severity")
            fields.setdefault("raw_event", record)
            base = Alert.from_dict(fields)
            if not base.hostname:
                base.hostname = _text(_field(record, "host.id") or record.get("asset_id"), "asset_id")
            if not base.hostname:
                raise ValueError("A hostname or stable asset ID is required")
            extra = base.extra
            ref = _text(record.get("source_record_id") or extra.get("source_record_id") or _field(record, "event.id")
                        or record.get("alert_id") or record.get("id"), "source_record_id")
            if not ref:
                win_id = record.get("EventRecordID") or _field(record, "winlog.record_id")
                ref = _digest([base.hostname, fields.get("Channel"), win_id, base.timestamp.isoformat()]) if win_id else _digest(record)
            base.extra = {
                **extra, "schema_version": 1, "source": source, "environment": environment,
                "source_record_id": ref,
                "asset_id": _text(record.get("asset_id") or _field(record, "host.id") or extra.get("asset_id"), "asset_id"),
                "boot_id": _text(record.get("boot_id") or _field(record, "host.boot.id") or extra.get("boot_id"), "boot_id"),
                "rule_version": _text(record.get("rule_version") or _field(record, "rule.version") or extra.get("rule_version"), "rule_version"),
            }
            if input_kind == "events":
                matches = []
                for rule, version in rules:
                    if _channel_matches(rule, fields) and evaluate_detection_block(rule["detection"], fields):
                        alert = Alert.from_dict(base.to_dict())
                        tags = [tag.removeprefix("attack.") for tag in rule.get("tags", [])]
                        alert.rule_id, alert.rule_name = rule["id"], rule["title"]
                        alert.severity = Severity(rule["level"])
                        alert.mitre_technique = next((t.upper() for t in tags if t.startswith("t") and t[1:2].isdigit()), "")
                        alert.mitre_tactic = next((t for t in tags if not t[1:2].isdigit()), "")
                        alert.extra["rule_version"] = version
                        matches.append(alert)
            else:
                base.rule_id = _text(_field(record, "rule.id") or base.rule_id, "rule_id")
                base.rule_name = _text(_field(record, "rule.name") or base.rule_name, "rule_name")
                matches = [base]
            for alert in matches:
                alert.alert_id = _digest([environment, source, ref, alert.rule_id])
                existing = alerts.get(alert.alert_id)
                if existing and existing.to_dict() != alert.to_dict():
                    raise ValueError("Conflicting records share a source identifier and rule")
                alerts[alert.alert_id] = alert
            if input_kind == "events" and creations is not None:
                creation = Creation.from_event(base, fields)
                if creation is not None:
                    creations.append(creation)
        except (TypeError, ValueError, OverflowError) as exc:
            rejected.append({"record": number, "reason": str(exc)})
    return list(alerts.values()), rejected
