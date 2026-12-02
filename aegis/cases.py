"""Versioned incident snapshots shared by the local service and browser replay."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict
from typing import Any

from aegis.config import AegisConfig
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.creation import Creation
from aegis.correlate.schema import Incident
from aegis.graph.builder import AttackGraphBuilder
from aegis.ingest.replay import normalize_records

SCHEMA_VERSION = 1


def fingerprint(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def build_cases(records: list, *, source: str = "file", environment: str = "default",
                input_kind: str = "alerts", config: AegisConfig | None = None) -> tuple[list, list]:
    config = config or AegisConfig()
    creations: list[Creation] = []
    alerts, rejected = normalize_records(records, source=source, environment=environment, input_kind=input_kind, creations=creations)
    incidents = CorrelationEngine(config).process(alerts, creations=creations)
    snapshots = []
    for incident in incidents:
        item = incident.to_dict()
        # Immutable case identity includes inputs and scoring policy. Later revisions
        # receive a new ID, so notes never move to a different body of evidence.
        del item["incident_id"]
        item["incident_id"] = fingerprint([SCHEMA_VERSION, source, environment, asdict(config.correlation),
                                            asdict(config.scoring), item])[:32]
        snapshots.append(item)
    return sorted(snapshots, key=lambda i: (-i["score"], i["incident_id"])), rejected


def case_bundle(item: dict, notes: list) -> dict:
    incident = Incident.from_dict(item)
    builder = AttackGraphBuilder()
    return {"schema_version": SCHEMA_VERSION, "incident": item, "notes": notes,
            "graph": builder.build(incident), "timeline": builder.build_timeline(incident)}


def redacted_summary(item: dict) -> dict:
    """Allowlist aggregate fields. Source text may occur anywhere inside a raw event."""
    return {"schema_version": SCHEMA_VERSION, "redacted": True, "severity": item["severity"],
            "score": item["score"], "alert_count": item["alert_count"],
            "host_count": len(item["hosts"]), "account_count": len(item["users"]),
            "techniques": [t for t in item["techniques"] if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t)]}

