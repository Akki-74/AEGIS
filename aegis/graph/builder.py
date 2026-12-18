"""
Attack-graph builder — converts AEGIS Incidents into Cytoscape.js graphs.

The ``AttackGraphBuilder`` transforms the entity-alert structure of a
correlated Incident into a JSON dict that can be fed directly to
Cytoscape.js for interactive, browser-based visualisation.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any


# ── Colour palettes ────────────────────────────────────────────────────
NODE_COLOURS: dict[str, str] = {
    "host": "#4A90D9",
    "user": "#E67E22",
    "process": "#27AE60",
    "ip": "#8E44AD",
    "session": "#F39C12",
    "logon_session": "#F39C12",
    "network_session": "#8E44AD",
}

EDGE_COLOURS: dict[str, str] = {
    "critical": "#E74C3C",
    "high": "#E67E22",
    "medium": "#F1C40F",
    "low": "#3498DB",
    "info": "#95A5A6",
}


def _iso(dt: datetime | None) -> str | None:
    """Return an ISO-8601 string or None."""
    return dt.isoformat() if dt else None


class AttackGraphBuilder:
    """Convert an Incident into Cytoscape.js graph structures."""

    def build(self, incident: Any) -> dict[str, Any]:
        """Build a Cytoscape.js-compatible JSON graph from *incident*."""
        if getattr(incident, "evidence_graph", None) is not None:
            return incident.evidence_graph
        nodes = self._build_nodes(incident)
        edges = self._build_edges(incident)
        return {"nodes": nodes, "edges": edges}

    def build_timeline(self, incident: Any) -> list[dict[str, Any]]:
        """Return a chronological list of alert events for *incident*."""
        timeline: list[dict[str, Any]] = []
        alerts = sorted(incident.alerts, key=lambda a: a.timestamp)
        for alert in alerts:
            # Technique list
            techs = getattr(alert, "mitre_techniques", None)
            if not techs and getattr(alert, "mitre_technique", None):
                techs = [alert.mitre_technique]
            elif not techs:
                techs = []

            # Severity str
            sev = alert.severity
            sev_str = sev.value if hasattr(sev, "value") else str(sev).lower()

            # Entities list
            entities_desc: list[str] = []
            if hasattr(alert, "entities") and alert.entities:
                for e in alert.entities:
                    label = getattr(e, "label", getattr(e, "entity_id", str(e)))
                    entities_desc.append(str(label))
            else:
                for f in ("hostname", "username", "process_guid", "source_ip", "dest_ip"):
                    val = getattr(alert, f, "")
                    if val:
                        entities_desc.append(f"{f}:{val}")

            link_type = getattr(alert, "link_type", "")
            aid = getattr(alert, "alert_id", getattr(alert, "id", ""))
            proc_guid = getattr(alert, "process_guid", "")
            parent_guid = getattr(alert, "parent_process_guid", "")
            hostname = getattr(alert, "hostname", "")
            username = getattr(alert, "username", "")
            rule_id = getattr(alert, "rule_id", "")
            tactic = getattr(alert, "mitre_tactic", "")

            timeline.append({
                "timestamp": _iso(alert.timestamp),
                "rule_id": rule_id,
                "rule_name": alert.rule_name,
                "severity": sev_str,
                "techniques": techs,
                "mitre_techniques": techs,
                "mitre_tactic": tactic,
                "hostname": hostname,
                "username": username,
                "user": username,
                "process_guid": proc_guid,
                "parent_process_guid": parent_guid,
                "entities": entities_desc,
                "link_type": link_type,
                "alert_id": aid,
            })
        return timeline

    @staticmethod
    def trace_root_cause(
        graph_data: dict[str, Any],
        timeline: list[dict[str, Any]],
        target_node_id: str | None = None,
    ) -> dict[str, Any]:
        """Trace causal paths backwards to root entities and forward blast radius."""
        nodes = {
            (n.get("data") or n)["id"]: (n.get("data") or n)
            for n in graph_data.get("nodes", [])
            if (n.get("data") or n).get("id")
        }
        edges = [
            (e.get("data") or e)
            for e in graph_data.get("edges", [])
            if (e.get("data") or e).get("source") and (e.get("data") or e).get("target")
        ]

        if not nodes:
            return {"root_nodes": [], "target_node": None, "path_nodes": [], "path_edges": [], "steps": []}

        # Identify causal/directed edges first; fall back to undirected neighbors if sparse.
        directed_types = {"observed_process_creation", "process_lineage", "process_access_sequence", "lateral_movement"}
        incoming: dict[str, list[dict[str, Any]]] = {nid: [] for nid in nodes}
        outgoing: dict[str, list[dict[str, Any]]] = {nid: [] for nid in nodes}
        undirected: dict[str, list[dict[str, Any]]] = {nid: [] for nid in nodes}

        for edge in edges:
            src, dst = edge["source"], edge["target"]
            eid = edge.get("id", "")
            ltype = edge.get("link_type", "")
            if src in undirected:
                undirected[src].append(edge)
            if dst in undirected:
                undirected[dst].append(edge)
            if ltype in directed_types or any(
                (r.get("is_direct_causal") or r.get("link_type") in directed_types)
                for r in edge.get("evidence_records", [])
            ):
                if dst in incoming:
                    incoming[dst].append(edge)
                if src in outgoing:
                    outgoing[src].append(edge)
            elif eid:
                pass

        # Choose target node if not provided: latest highest-severity alert process/host
        chosen_target = target_node_id if target_node_id in nodes else None
        if not chosen_target and timeline:
            sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            latest_top = max(
                timeline,
                key=lambda ev: (sev_rank.get(str(ev.get("severity", "info")).lower(), 0), str(ev.get("timestamp", ""))),
            )
            proc_hint = latest_top.get("process_guid") or ""
            host_hint = latest_top.get("hostname") or ""
            for nid in nodes:
                if proc_hint and proc_hint in nid:
                    chosen_target = nid
                    break
            if not chosen_target and host_hint:
                for nid in nodes:
                    if host_hint.lower() in nid.lower():
                        chosen_target = nid
                        break
        if not chosen_target:
            chosen_target = next(iter(nodes))

        # BFS backwards along causal incoming edges from chosen_target
        visited_nodes: set[str] = {chosen_target}
        visited_edges: list[str] = []
        queue: list[str] = [chosen_target]
        steps: list[dict[str, Any]] = []
        while queue:
            curr = queue.pop(0)
            preds = incoming.get(curr, [])
            if not preds and len(visited_nodes) == 1:
                # Expand one hop on undirected session/co-occurrence edges if no causal incoming edge
                preds = [e for e in undirected.get(curr, []) if e.get("target") == curr or e.get("source") == curr]
            for edge in preds:
                edge_id = edge.get("id")
                other = edge["source"] if edge["target"] == curr else edge["target"]
                if edge_id and edge_id not in visited_edges:
                    visited_edges.append(edge_id)
                    steps.append({
                        "edge_id": edge_id,
                        "from": edge["source"],
                        "to": edge["target"],
                        "link_type": edge.get("link_type", "association"),
                        "reason": (
                            edge.get("evidence_records", [{}])[0].get("reason", "")
                            if edge.get("evidence_records")
                            else ""
                        ),
                    })
                if other not in visited_nodes:
                    visited_nodes.add(other)
                    queue.append(other)

        root_nodes = [
            nid for nid in visited_nodes if not any(e["source"] in visited_nodes and e["source"] != nid for e in incoming.get(nid, []))
        ]
        if not root_nodes:
            root_nodes = sorted(visited_nodes)[:1]

        return {
            "target_node": chosen_target,
            "root_nodes": sorted(root_nodes),
            "path_nodes": sorted(visited_nodes),
            "path_edges": visited_edges,
            "steps": list(reversed(steps)),
        }

    def _build_nodes(self, incident: Any) -> list[dict[str, Any]]:
        """Produce Cytoscape node elements from incident entities."""
        nodes: list[dict[str, Any]] = []
        raw_entities = incident.entities
        if isinstance(raw_entities, dict):
            entity_list = list(raw_entities.values())
        elif isinstance(raw_entities, (set, list)):
            entity_list = list(raw_entities)
        else:
            entity_list = []

        seen_ids: set[str] = set()

        for entity in entity_list:
            eid = getattr(entity, "entity_id", getattr(entity, "id", str(entity)))
            if eid in seen_ids:
                continue
            seen_ids.add(eid)

            etype_obj = getattr(entity, "entity_type", getattr(entity, "type", "host"))
            etype_str = etype_obj.value if hasattr(etype_obj, "value") else str(etype_obj).lower()

            label = getattr(entity, "label", eid)
            first_seen = getattr(entity, "first_seen", None)
            last_seen = getattr(entity, "last_seen", None)

            nodes.append({
                "data": {
                    "id": eid,
                    "label": label,
                    "type": etype_str,
                    "colour": NODE_COLOURS.get(etype_str, "#64748B"),
                    "first_seen": _iso(first_seen),
                    "last_seen": _iso(last_seen),
                }
            })

        # Also ensure hosts and users from alerts exist as nodes if not present
        for alert in incident.alerts:
            host = getattr(alert, "hostname", "")
            user = getattr(alert, "username", "")
            if host and host not in seen_ids:
                seen_ids.add(host)
                nodes.append({
                    "data": {
                        "id": host,
                        "label": host,
                        "type": "host",
                        "colour": NODE_COLOURS["host"],
                    }
                })
            if user and user not in seen_ids:
                seen_ids.add(user)
                nodes.append({
                    "data": {
                        "id": user,
                        "label": user,
                        "type": "user",
                        "colour": NODE_COLOURS["user"],
                    }
                })

        return nodes

    def _build_edges(self, incident: Any) -> list[dict[str, Any]]:
        """Produce Cytoscape edge elements from incident alerts."""
        edges: list[dict[str, Any]] = []
        sorted_alerts = sorted(incident.alerts, key=lambda a: a.timestamp)

        for idx, alert in enumerate(sorted_alerts):
            source, target = self._resolve_edge_endpoints(alert)
            if not source or not target:
                continue

            techs = getattr(alert, "mitre_techniques", None)
            if not techs and getattr(alert, "mitre_technique", None):
                techs = [alert.mitre_technique]
            elif not techs:
                techs = []
            technique_label = ", ".join(techs) if techs else alert.rule_name

            sev = alert.severity
            sev_str = sev.value if hasattr(sev, "value") else str(sev).lower()
            aid = getattr(alert, "alert_id", getattr(alert, "id", f"a{idx}"))

            edges.append({
                "data": {
                    "id": f"e{idx}-{aid[:8]}",
                    "source": source,
                    "target": target,
                    "label": technique_label,
                    "link_type": getattr(alert, "link_type", ""),
                    "timestamp": _iso(alert.timestamp),
                    "severity": sev_str,
                    "colour": EDGE_COLOURS.get(sev_str, "#95A5A6"),
                }
            })
        return edges

    @staticmethod
    def _resolve_edge_endpoints(alert: Any) -> tuple[str | None, str | None]:
        """Determine source and target entity IDs for an edge."""
        source = getattr(alert, "source_entity_id", None)
        target = getattr(alert, "target_entity_id", None)
        if source and target:
            return source, target

        # Check hostname and username
        host = getattr(alert, "hostname", "")
        user = getattr(alert, "username", "")
        proc = getattr(alert, "process_guid", "")
        sip = getattr(alert, "source_ip", "")
        dip = getattr(alert, "dest_ip", "")

        if sip and dip:
            return sip, dip
        if host and user:
            return user, host
        if host and proc:
            return proc, host

        # Fall back to entities list if available
        entities = getattr(alert, "entities", [])
        if len(entities) >= 2:
            s_id = getattr(entities[0], "entity_id", getattr(entities[0], "id", None))
            t_id = getattr(entities[1], "entity_id", getattr(entities[1], "id", None))
            return s_id, t_id
        elif len(entities) == 1:
            eid = getattr(entities[0], "entity_id", getattr(entities[0], "id", None))
            return eid, eid

        if host:
            return host, host
        return None, None
