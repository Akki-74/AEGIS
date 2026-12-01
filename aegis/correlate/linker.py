"""
aegis.correlate.linker
======================

Enrich the entity graph with typed, confidence-weighted edges that
capture the *semantic reason* two alerts are related.

Link types
----------
1. **Process lineage** — ``parent_process_guid`` ↔ ``process_guid``
   chains.  Confidence: 0.95 (deterministic link, slight discount for
   potential GUID reuse despite our composite-key mitigation).

2. **Session continuity** — Same Logon ID on the same host.
   Confidence: 0.90.

3. **Network session / lateral movement** — A process on host A opens a
   connection to host B (``source_ip`` → ``dest_ip``), then a logon
   appears on host B within *N* seconds.  This is the classic
   lateral-movement indicator.  Confidence: 0.75 (heuristic, may be
   coincidental).

4. **User activity** — Same normalised user active on multiple hosts
   within a configurable time window.  Confidence: 0.60 (weak — normal
   for admins).

Edge attributes
~~~~~~~~~~~~~~~
Every edge added by the linker carries:

* ``link_type`` — one of ``"process_lineage"``, ``"session_continuity"``,
  ``"lateral_movement"``, ``"user_activity"``.
* ``confidence`` — float in ``[0.0, 1.0]``.
* ``temporal_distance_seconds`` — absolute seconds between the two
  alerts that motivated the edge.
"""

from __future__ import annotations

import logging
from itertools import groupby
from typing import Any
from uuid import UUID

import networkx as nx  # type: ignore[import-untyped]

from aegis.correlate.entity_resolution import EntityResolver, access_processes, host_key, process_or_session_key, scoped_key
from aegis.correlate.schema import Alert, Entity, EntityType, EvidenceType, LinkEvidence

logger = logging.getLogger(__name__)

# Default lateral-movement window (seconds).  Overridable via config.
_DEFAULT_LATERAL_WINDOW_S: int = 120

# Default user-activity window (seconds).
_DEFAULT_USER_ACTIVITY_WINDOW_S: int = 1800  # 30 minutes


class AlertLinker:
    """Enrich an entity graph with semantically-typed edges.

    Parameters
    ----------
    lateral_movement_window_s:
        Maximum seconds between a network connection from host A → B
        and a logon on host B for us to infer lateral movement.
    user_activity_window_s:
        Maximum seconds between two alerts sharing the same user on
        different hosts for us to add a ``user_activity`` edge.
    """

    def __init__(
        self,
        lateral_movement_window_s: int = _DEFAULT_LATERAL_WINDOW_S,
        user_activity_window_s: int = _DEFAULT_USER_ACTIVITY_WINDOW_S,
        min_confidence: float = 0.50,
        exclude_weak_contextual_from_merge: bool = True,
        include_process_access_sequences: bool = True,
    ) -> None:
        self.lateral_movement_window_s = lateral_movement_window_s
        self.user_activity_window_s = user_activity_window_s
        self.min_confidence = min_confidence
        self.exclude_weak_contextual_from_merge = exclude_weak_contextual_from_merge
        self.include_process_access_sequences = include_process_access_sequences

    # ── Public API ─────────────────────────────────────────────────

    def link(
        self,
        entity_graph: nx.Graph,
        alerts: list[Alert],
    ) -> nx.Graph:
        """Return a copy of *entity_graph* enriched with link-type edges.

        The original graph is **not** mutated; a deep copy is returned.

        Parameters
        ----------
        entity_graph:
            The entity graph produced by
            :meth:`EntityResolver.build_entity_graph`.
        alerts:
            The same flat alert list used to build the graph.

        Returns
        -------
        nx.Graph
            Enriched graph with ``link_type``, ``confidence``, and
            ``temporal_distance_seconds`` edge attributes.
        """
        graph: nx.Graph = entity_graph.copy()

        # Sort alerts once for temporal comparisons.
        sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)

        # Build lookup indices for each linking strategy.
        self._link_process_lineage(graph, sorted_alerts)
        self._link_session_continuity(graph, sorted_alerts)
        self._link_lateral_movement(graph, sorted_alerts)
        self._link_user_activity(graph, sorted_alerts)
        if self.include_process_access_sequences:
            self._link_process_access(graph, sorted_alerts)

        logger.info(
            "Linker produced graph with %d nodes, %d edges",
            graph.number_of_nodes(),
            graph.number_of_edges(),
        )
        return graph

    # ── Linking strategies ─────────────────────────────────────────

    def _link_process_access(self, graph: nx.Graph, alerts: list[Alert]) -> None:
        """Join an access to the target's next observed access within two seconds."""
        next_source: dict[str, tuple[Alert, Entity]] = {}
        ordered = sorted(alerts, key=lambda a: (a.timestamp, a.alert_id), reverse=True)
        for _, simultaneous in groupby(ordered, key=lambda a: a.timestamp):
            sources = {}
            for alert in simultaneous:
                access = access_processes(alert)
                if not access or not alert.hostname:
                    continue
                src, dst = access
                actor = Entity(EntityType.PROCESS, process_or_session_key(alert, alert.process_guid or src))
                sources[process_or_session_key(alert, UUID(src).hex)] = (alert, actor)
                following = next_source.get(process_or_session_key(alert, UUID(dst).hex))
                if following is None:
                    continue
                later, target = following
                seconds = (later.timestamp - alert.timestamp).total_seconds()
                if seconds > 2:
                    continue
                # Only the two witnessed records justify this merge. Other records
                # on this entity edge retain their original clustering behavior.
                edge = graph.get_edge_data(actor, target, {})
                cluster_ids = edge.get("cluster_ids")
                if cluster_ids is None:
                    cluster_ids = set(edge.get("alert_ids", ()))
                self._add_link_edge(
                    graph, actor, target, link_type="process_access_sequence",
                    temporal_distance_seconds=seconds, confidence=0.80,
                    evidence_type=EvidenceType.INFERRED_ASSOCIATION, is_direct_causal=False,
                    evidence_summary=f"Sysmon access target {dst} acted as the source of the next recorded access {seconds:.3f}s later.",
                    alert_ids={alert.alert_id, later.alert_id}, endpoints=(alert.alert_id, later.alert_id),
                )
                graph[actor][target]["cluster_ids"] = cluster_ids
            next_source.update(sources)

    def _link_process_lineage(
        self,
        graph: nx.Graph,
        alerts: list[Alert],
    ) -> None:
        """Link child → parent process entities.

        If alert A has ``process_guid = X`` and alert B has
        ``parent_process_guid = X`` (on the same host), we add an edge
        between the two *process* entities.
        """
        # Index: composite process key → list[Alert]
        proc_index: dict[str, list[Alert]] = {}
        for alert in alerts:
            if alert.process_guid:
                key = process_or_session_key(alert, alert.process_guid)
                proc_index.setdefault(key, []).append(alert)

        for alert in alerts:
            if not alert.parent_process_guid:
                continue

            parent_key = process_or_session_key(alert, alert.parent_process_guid)
            child_key = process_or_session_key(alert, alert.process_guid)
            if not alert.process_guid:
                continue

            parent_entity = Entity(
                entity_type=EntityType.PROCESS,
                entity_id=parent_key,
            )
            child_entity = Entity(
                entity_type=EntityType.PROCESS,
                entity_id=child_key,
            )

            if parent_entity not in graph or child_entity not in graph:
                continue

            # Temporal distance: use the earliest alert referencing each
            # entity.
            parent_alerts = proc_index.get(parent_key, [])
            if not parent_alerts:
                continue

            td = abs(
                (alert.timestamp - parent_alerts[0].timestamp).total_seconds()
            )

            self._add_link_edge(
                graph,
                parent_entity,
                child_entity,
                link_type="process_lineage",
                confidence=0.95,
                temporal_distance_seconds=td,
                evidence_type=EvidenceType.DIRECT_CAUSAL,
                is_direct_causal=True,
                evidence_summary=f"Direct process tree lineage ({parent_key} -> {child_key})",
                alert_ids={alert.alert_id, parent_alerts[0].alert_id},
                endpoints=(parent_alerts[0].alert_id, alert.alert_id),
            )

        logger.debug("Process-lineage linking complete.")

    def _link_session_continuity(
        self,
        graph: nx.Graph,
        alerts: list[Alert],
    ) -> None:
        """Link alerts that share the same Logon ID on the same host.

        The logon-session entity is already composite
        (``hostname|logon_id``), so we just look for co-occurrence.
        """
        session_index: dict[str, list[Alert]] = {}
        for alert in alerts:
            if alert.logon_id:
                key = process_or_session_key(alert, alert.logon_id.lower().strip())
                session_index.setdefault(key, []).append(alert)

        for session_key, session_alerts in session_index.items():
            if len(session_alerts) < 2:
                continue

            session_entity = Entity(
                entity_type=EntityType.LOGON_SESSION,
                entity_id=session_key,
            )

            if session_entity not in graph:
                continue

            # Connect host entity to session entity (reinforce).
            hostname = host_key(session_alerts[0])
            host_entity = Entity(
                entity_type=EntityType.HOST,
                entity_id=hostname,
            )

            if host_entity in graph:
                td = abs(
                    (
                        session_alerts[-1].timestamp
                        - session_alerts[0].timestamp
                    ).total_seconds()
                )
                self._add_link_edge(
                    graph,
                    host_entity,
                    session_entity,
                    link_type="session_continuity",
                    confidence=0.90,
                    temporal_distance_seconds=td,
                    evidence_type=EvidenceType.SESSION_CONTINUITY,
                    is_direct_causal=False,
                    evidence_summary=f"Logon session continuity ({session_key}) across {len(session_alerts)} alert(s)",
                    alert_ids={a.alert_id for a in session_alerts},
                    endpoints=(session_alerts[0].alert_id, session_alerts[-1].alert_id),
                )

        logger.debug("Session-continuity linking complete.")

    def _link_lateral_movement(
        self,
        graph: nx.Graph,
        alerts: list[Alert],
    ) -> None:
        """Detect lateral-movement edges.

        Heuristic:
        1. Find alerts with a ``dest_ip`` (outbound connection from
           host A).
        2. Find subsequent alerts on the destination host (matched by
           IP) that contain a logon event within
           ``lateral_movement_window_s``.
        3. Add an edge between the source-host entity and the
           destination-host entity with ``link_type="lateral_movement"``.
        """
        # Build a reverse index: IP → hostname(s) observed for that IP.
        ip_to_hosts: dict[str, set[str]] = {}
        for alert in alerts:
            host = host_key(alert)
            if alert.source_ip:
                ip_to_hosts.setdefault(scoped_key(alert, alert.source_ip), set()).add(host)
            if alert.dest_ip:
                ip_to_hosts.setdefault(scoped_key(alert, alert.dest_ip), set()).add(host)

        # Build index: hostname → sorted alerts with logon_id set
        host_logon_alerts: dict[str, list[Alert]] = {}
        for alert in alerts:
            if alert.logon_id:
                host = host_key(alert)
                host_logon_alerts.setdefault(host, []).append(alert)

        for alert in alerts:
            if not alert.dest_ip:
                continue

            src_host = host_key(alert)
            dest_hosts = ip_to_hosts.get(scoped_key(alert, alert.dest_ip), set()) - {src_host}

            for dest_host in dest_hosts:
                logon_alerts = host_logon_alerts.get(dest_host, [])
                for logon_alert in logon_alerts:
                    td = (
                        logon_alert.timestamp - alert.timestamp
                    ).total_seconds()
                    if 0 <= td <= self.lateral_movement_window_s:
                        src_entity = Entity(
                            entity_type=EntityType.HOST,
                            entity_id=src_host,
                        )
                        dst_entity = Entity(
                            entity_type=EntityType.HOST,
                            entity_id=dest_host,
                        )
                        # Ensure both nodes exist.
                        if src_entity in graph and dst_entity in graph:
                            self._add_link_edge(
                                graph,
                                src_entity,
                                dst_entity,
                                link_type="lateral_movement",
                                confidence=0.75,
                                temporal_distance_seconds=td,
                                evidence_type=EvidenceType.INFERRED_ASSOCIATION,
                                is_direct_causal=False,
                                evidence_summary=f"Inferred network lateral hop: {src_host} -> {dest_host} followed by logon in {td:.1f}s",
                                alert_ids={alert.alert_id, logon_alert.alert_id},
                                endpoints=(alert.alert_id, logon_alert.alert_id),
                            )

        logger.debug("Lateral-movement linking complete.")

    def _link_user_activity(
        self,
        graph: nx.Graph,
        alerts: list[Alert],
    ) -> None:
        """Link hosts where the same user is active within a time window.

        This is a *weak* signal — administrators routinely log into many
        hosts — so confidence is lower (0.60).
        """
        resolver = EntityResolver()

        # user_entity_id → list[(host_entity, alert)]
        user_index: dict[str, list[tuple[Entity, Alert]]] = {}
        for alert in alerts:
            if not alert.username:
                continue
            user_ent = resolver._normalise_user(alert.username)
            if user_ent is None:
                continue
            host_ent = Entity(
                entity_type=EntityType.HOST,
                entity_id=host_key(alert),
            )
            user_index.setdefault(scoped_key(alert, user_ent.entity_id), []).append(
                (host_ent, alert)
            )

        for entries in user_index.values():
            # Sort by timestamp.
            entries.sort(key=lambda x: x[1].timestamp)
            for i in range(len(entries)):
                for j in range(i + 1, len(entries)):
                    host_a, alert_a = entries[i]
                    host_b, alert_b = entries[j]
                    if host_a == host_b:
                        continue  # same host — not interesting here
                    td = abs(
                        (
                            alert_b.timestamp - alert_a.timestamp
                        ).total_seconds()
                    )
                    if td > self.user_activity_window_s:
                        break  # sorted — no point checking further
                    if host_a in graph and host_b in graph:
                        self._add_link_edge(
                            graph,
                            host_a,
                            host_b,
                            link_type="user_activity",
                            confidence=0.60,
                            temporal_distance_seconds=td,
                            evidence_type=EvidenceType.CONTEXTUAL_ASSOCIATION,
                            is_direct_causal=False,
                            evidence_summary=f"Shared user activity: {entries[0][1].username} across {host_a.entity_id} and {host_b.entity_id}",
                            alert_ids={alert_a.alert_id, alert_b.alert_id},
                            endpoints=(alert_a.alert_id, alert_b.alert_id),
                            exclude_from_hard_clustering=self.exclude_weak_contextual_from_merge,
                        )

        logger.debug("User-activity linking complete.")

    # ── Edge helper ────────────────────────────────────────────────

    @staticmethod
    def _add_link_edge(
        graph: nx.Graph,
        u: Entity,
        v: Entity,
        *,
        link_type: str,
        confidence: float,
        temporal_distance_seconds: float,
        evidence_type: EvidenceType = EvidenceType.INFERRED_ASSOCIATION,
        is_direct_causal: bool = False,
        evidence_summary: str = "",
        alert_ids: set[str] | None = None,
        endpoints: tuple[str, str] = ("", ""),
        exclude_from_hard_clustering: bool = False,
    ) -> None:
        """Add or update a semantically-typed edge with retained causal/associative evidence."""
        aids = set(alert_ids or set())
        evidence_entry = LinkEvidence(
            evidence_type=evidence_type,
            is_direct_causal=is_direct_causal,
            confidence=confidence,
            source_alert_id=endpoints[0],
            target_alert_id=endpoints[1],
            reason=evidence_summary,
            timestamp_delta_seconds=temporal_distance_seconds,
        )

        record = {**evidence_entry.to_dict(), "link_type": link_type, "alert_ids": sorted(aids)}
        if graph.has_edge(u, v):
            data: dict[str, Any] = graph[u][v]
            existing_types: set[str] = data.setdefault(
                "link_types", {data.get("link_type", "unknown")}
            )
            existing_types.add(link_type)
            data["link_types"] = existing_types
            data["confidence"] = max(data.get("confidence", 0.0), confidence)
            data["temporal_distance_seconds"] = min(
                data.get("temporal_distance_seconds", float("inf")),
                temporal_distance_seconds,
            )
            data["is_direct_causal"] = data.get("is_direct_causal", False) or is_direct_causal
            edge_aids: set[str] = data.setdefault("alert_ids", set())
            if "weight" in data and "observed_ids" not in data:
                data["observed_ids"] = edge_aids.copy()
            edge_aids.update(aids)
            data["alert_ids"] = edge_aids

            ev_records: list[dict[str, Any]] = data.setdefault("evidence_records", [])
            ev_records.append(record)
            data["evidence_records"] = ev_records

            # Only mark excluded if all explaining heuristics agree
            if "exclude_from_hard_clustering" in data:
                data["exclude_from_hard_clustering"] = (
                    data["exclude_from_hard_clustering"] and exclude_from_hard_clustering
                )
            else:
                data["exclude_from_hard_clustering"] = exclude_from_hard_clustering

            data["link_type"] = max(
                existing_types,
                key=lambda lt: {
                    "process_lineage": 4,
                    "process_access_sequence": 3.5,
                    "session_continuity": 3,
                    "lateral_movement": 2,
                    "user_activity": 1,
                }.get(lt, 0),
            )
        else:
            graph.add_edge(
                u,
                v,
                link_type=link_type,
                link_types={link_type},
                confidence=confidence,
                temporal_distance_seconds=temporal_distance_seconds,
                evidence_type=evidence_type.value,
                is_direct_causal=is_direct_causal,
                evidence_records=[record],
                alert_ids=aids,
                exclude_from_hard_clustering=exclude_from_hard_clustering,
            )
