"""Project the correlation graph onto the source records belonging to one case."""
from __future__ import annotations

from typing import Any

import networkx as nx

from aegis.correlate.schema import Alert, Entity


def node_id(entity: Entity) -> str:
    return f"{entity.entity_type.value}:{entity.entity_id}"


def incident_graph(graph: nx.Graph, entities: set[Entity], alerts: list[Alert]) -> dict[str, Any]:
    times = {a.alert_id: a.timestamp for a in alerts}
    nodes = [{"data": {"id": node_id(e), "label": e.entity_id, "type": e.entity_type.value}}
             for e in sorted(entities, key=node_id)]
    edges = []
    for u, v, data in graph.subgraph(entities).edges(data=True):
        ids = sorted(times.keys() & data.get("alert_ids", set()), key=lambda i: (times[i], i))
        if not ids:
            continue
        evidence = []
        for record in data.get("evidence_records", []):
            references = record.get("alert_ids", [record["source_alert_id"], record["target_alert_id"]])
            if references and all(i in times for i in references):
                evidence.append(record)
        if not evidence:
            # The resolver joins pairs of entities observed in the same event.
            observed_ids = data.get("observed_ids", ids if "weight" in data else ())
            for aid in (aid for aid in ids if aid in observed_ids):
                evidence.append({"evidence_type": "co_occurrence", "link_type": "co_occurrence",
                                 "alert_ids": [aid], "source_alert_id": aid, "target_alert_id": aid,
                                 "confidence": None, "timestamp_delta_seconds": 0,
                                 "reason": "Both entities occur in this source record."})
        if not evidence:
            continue
        source, target = sorted((node_id(u), node_id(v)))
        kind = evidence[0].get("link_type", "co_occurrence")
        edges.append({"data": {"source": source, "target": target, "link_type": kind,
                               "label": kind.replace("_", " "), "alert_ids": ids,
                               "evidence_records": evidence}})
    edges.sort(key=lambda e: (e["data"]["source"], e["data"]["target"]))
    for i, edge in enumerate(edges):
        edge["data"]["id"] = f"edge-{i}"
    return {"nodes": nodes, "edges": edges}

