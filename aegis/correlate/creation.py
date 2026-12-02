"""Retained Sysmon process creations and their case-local evidence paths."""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import PureWindowsPath
from uuid import UUID

from aegis.correlate.entity_resolution import access_processes, process_or_session_key
from aegis.correlate.schema import Alert

SHARED_PARENTS = {"system", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
                  "explorer.exe", "csrss.exe", "smss.exe", "wmiprvse.exe", "taskhostw.exe"}


def process_scope(alert: Alert) -> tuple[str, str, str]:
    asset = str(alert.extra.get("asset_id") or alert.hostname).strip().casefold()
    return alert.extra.get("environment", "default"), asset, alert.extra.get("boot_id", "")


def guid(value) -> str:
    try:
        parsed = UUID(str(value))
        return str(parsed) if parsed.int else ""
    except ValueError:
        return ""


@dataclass(frozen=True)
class Creation:
    environment: str
    host: str
    boot: str
    child: str
    parent: str
    image: str
    parent_image: str
    timestamp: str
    source: str
    source_record_id: str

    @classmethod
    def from_event(cls, base: Alert, fields: dict) -> Creation | None:
        if str(fields.get("EventID")) != "1" or str(fields.get("Channel")).casefold() != "microsoft-windows-sysmon/operational":
            return None
        child, parent = guid(base.process_guid), guid(base.parent_process_guid)
        if not child or not parent or child == parent:
            return None
        extra = base.extra
        return cls(*process_scope(base), child, parent,
                   str(fields.get("Image") or ""), str(fields.get("ParentImage") or ""),
                   base.timestamp.isoformat(), extra["source"], extra["source_record_id"])


class CreationIndex:
    """Only a directly observed parent acting in another alert can trigger a merge."""

    def __init__(self, creations: list[Creation], alerts: list[Alert], window_minutes: int):
        births: dict[tuple, Creation] = {}
        ambiguous = set()
        for creation in sorted(creations, key=lambda r: (r.source, r.source_record_id)):
            key = (creation.environment, creation.host, creation.boot, creation.child)
            old = births.setdefault(key, creation)
            if (old.parent, old.timestamp, old.parent_image.casefold()) != (creation.parent, creation.timestamp, creation.parent_image.casefold()):
                ambiguous.add(key)
        self.paths: dict[str, set[Creation]] = defaultdict(set)
        self.witnesses: dict[str, list[tuple[str, Creation]]] = defaultdict(list)
        self.context_only_parents: set[str] = set()
        actors: dict[tuple, list[tuple[datetime, str]]] = defaultdict(list)
        # Engine supplies alerts sorted by timestamp and ID.
        for alert in alerts:
            scope = process_scope(alert)
            access = access_processes(alert)
            subject = guid(access[0] if access else alert.process_guid)
            if subject:
                actors[(*scope, subject)].append((alert.timestamp, alert.alert_id))
            for process in {subject, guid(access[1]) if access else ""} - {""}:
                seen = {process}
                observed = alert.timestamp
                for _ in range(4):
                    key = (*scope, process)
                    birth = births.get(key)
                    if birth is None or key in ambiguous or birth.parent in seen:
                        break
                    born = datetime.fromisoformat(birth.timestamp)
                    if (born - observed).total_seconds() > 1:
                        break
                    self.paths[alert.alert_id].add(birth)
                    process, observed = birth.parent, born
                    seen.add(process)

        for alert in alerts:
            access = access_processes(alert)
            referenced = {guid(alert.process_guid)}
            if access:
                referenced.update(map(guid, access))
            for row in self.paths.get(alert.alert_id, ()):
                parent_name = PureWindowsPath(row.parent_image).name.casefold()
                if row.child not in referenced:
                    continue
                born = datetime.fromisoformat(row.timestamp)
                parent_key = (row.environment, row.host, row.boot, row.parent)
                parent_birth = births.get(parent_key)
                context_only = not parent_name or parent_name in SHARED_PARENTS or parent_key in ambiguous
                if parent_birth:
                    age = (born - datetime.fromisoformat(parent_birth.timestamp)).total_seconds()
                    context_only |= not -1 <= age <= window_minutes * 60
                if context_only:
                    if guid(alert.parent_process_guid) == row.parent:
                        self.context_only_parents.add(alert.alert_id)
                    continue
                if abs((alert.timestamp - born).total_seconds()) > 30:
                    continue
                candidates = actors.get(parent_key, [])
                pos = bisect_left(candidates, (alert.timestamp, ""))
                nearby = [(abs((ts - alert.timestamp).total_seconds()), aid) for ts, aid in candidates[max(0,pos-1):pos+2]
                          if aid != alert.alert_id and abs((ts - born).total_seconds()) <= 30]
                if nearby:
                    self.witnesses[alert.alert_id].append((min(nearby)[1], row))

    def pairs(self):
        return ((aid, other) for aid, witnesses in self.witnesses.items() for other, _ in witnesses)

    def project(self, graph: dict, alerts: list[Alert]) -> None:
        ids = {a.alert_id for a in alerts}
        nodes = {n["data"]["id"]: n["data"] for n in graph["nodes"]}
        # Reuse the resolver's original spelling when an entity already exists.
        aliases = {}
        for a in alerts:
            access = access_processes(a)
            for raw in (a.process_guid, a.parent_process_guid, access[0] if access else ""):
                identifier = "process:" + process_or_session_key(a, raw)
                if raw and identifier in nodes:
                    aliases[process_or_session_key(a, guid(raw))] = identifier
        edges: dict[Creation, set[str]] = defaultdict(set)
        for a in alerts:
            for row in self.paths.get(a.alert_id, ()):
                edges[row].add(a.alert_id)
        anchors = {a.alert_id: a for a in alerts}
        for row in sorted(edges, key=lambda r: (r.source, r.source_record_id, r.child)):
            references = edges[row]
            anchor = anchors[min(references)]
            endpoints = []
            for value, image in ((row.parent, row.parent_image), (row.child, row.image)):
                key = process_or_session_key(anchor, value)
                identifier = aliases.get(key, "process:" + key)
                if identifier not in nodes:
                    nodes[identifier] = {"id": identifier, "label": key, "type": "process"}
                    graph["nodes"].append({"data": nodes[identifier]})
                if image:
                    nodes[identifier]["label"] = f"{PureWindowsPath(image).name} · {value}"
                endpoints.append(identifier)
            witnesses = sorted([aid, other] for aid in references for other, birth in self.witnesses.get(aid, ())
                               if birth == row and other in ids)
            linked = sorted(references | {other for _, other in witnesses})
            proof = {"link_type": "observed_process_creation", "evidence_type": "process_creation",
                     "is_direct_causal": True, "alert_ids": linked,
                     "source_alert_id": witnesses[0][0] if witnesses else linked[0],
                     "target_alert_id": witnesses[0][1] if witnesses else linked[0],
                     "reason": "Sysmon Event 1 records this parent creating this child.",
                     "supporting_record": asdict(row), "merge_witnesses": witnesses}
            graph["edges"].append({"data": {"id": f"edge-{len(graph['edges'])}", "source": endpoints[0],
                "target": endpoints[1], "label": "created process", "link_type": "observed_process_creation",
                "alert_ids": linked, "evidence_records": [proof]}})
