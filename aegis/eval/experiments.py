"""Correlation Experimentation Laboratory: side-by-side comparison of clustering strategies."""

from __future__ import annotations

import json
import time
import tracemalloc
from datetime import timedelta
from itertools import combinations
from pathlib import Path
from typing import Any

import networkx as nx

from aegis.config import AegisConfig, CorrelationConfig
from aegis.correlate.creation import Creation
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.entity_resolution import EntityResolver
from aegis.correlate.linker import AlertLinker
from aegis.correlate.schema import Alert
from aegis.correlate.windowing import DisjointSet, TemporalClusterer
from aegis.ingest.replay import normalize_records, read_records

StrategyPair = tuple[str, str]


def _pairs(groups: list[list[str]]) -> set[StrategyPair]:
    return {pair for group in groups for pair in combinations(sorted(group), 2)}


def _cluster_metrics(
    clusters: list[list[Alert]],
    total_alerts: int,
    elapsed_ms: float,
    peak_kb: float,
    ground_truth_groups: list[list[str]] | None = None,
) -> dict[str, Any]:
    count = len(clusters)
    noise_reduction = round(max(0.0, 1.0 - (count / total_alerts)) * 100, 1) if total_alerts else 0.0
    compression = round(total_alerts / count, 2) if count else 0.0

    result: dict[str, Any] = {
        "incidents": count,
        "noise_reduction_pct": noise_reduction,
        "compression_ratio": compression,
        "elapsed_ms": round(elapsed_ms, 3),
        "peak_memory_kb": round(peak_kb, 2),
        "cluster_sizes": sorted((len(g) for g in clusters), reverse=True),
        "false_merges": None,
        "false_splits": None,
        "precision": None,
        "recall": None,
        "f1": None,
        "purity": None,
    }

    if ground_truth_groups:
        expected_pairs = _pairs(ground_truth_groups)
        actual_groups = [[a.alert_id for a in g] for g in clusters]
        actual_pairs = _pairs(actual_groups)
        tp = len(actual_pairs & expected_pairs)
        fp = len(actual_pairs - expected_pairs)
        fn = len(expected_pairs - actual_pairs)
        prec = round(tp / len(actual_pairs), 4) if actual_pairs else (1.0 if not expected_pairs else 0.0)
        rec = round(tp / len(expected_pairs), 4) if expected_pairs else 1.0
        f1 = round((2 * prec * rec) / (prec + rec), 4) if (prec + rec) > 0 else 0.0

        # Compute cluster purity against ground-truth labels
        label_of: dict[str, int] = {aid: idx for idx, grp in enumerate(ground_truth_groups) for aid in grp}
        correct = 0
        total_labeled = 0
        for grp in actual_groups:
            counts: dict[int, int] = {}
            for aid in grp:
                if aid in label_of:
                    lbl = label_of[aid]
                    counts[lbl] = counts.get(lbl, 0) + 1
                    total_labeled += 1
            if counts:
                correct += max(counts.values())
        purity = round(correct / total_labeled, 4) if total_labeled else None

        result.update({
            "false_merges": fp,
            "false_splits": fn,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "purity": purity,
        })

    return result


def _run_time_based(alerts: list[Alert], window_min: int, gap_min: int) -> list[list[Alert]]:
    ordered = sorted(alerts, key=lambda a: (a.timestamp, a.alert_id))
    if not ordered:
        return []
    limit = timedelta(minutes=min(window_min, gap_min))
    groups: list[list[Alert]] = [[ordered[0]]]
    for alert in ordered[1:]:
        if alert.timestamp - groups[-1][-1].timestamp > limit:
            groups.append([])
        groups[-1].append(alert)
    return groups


def _run_entity_based(alerts: list[Alert], window_min: int, gap_min: int) -> list[list[Alert]]:
    resolver = EntityResolver()
    entity_graph = resolver.build_entity_graph(alerts)
    return TemporalClusterer(window_minutes=window_min, gap_timeout_minutes=gap_min).cluster(entity_graph, alerts)


def _run_process_lineage(alerts: list[Alert], window_min: int, gap_min: int) -> list[list[Alert]]:
    ordered = sorted(alerts, key=lambda a: (a.timestamp, a.alert_id))
    resolver = EntityResolver()
    entity_graph = resolver.build_entity_graph(ordered)
    linker = AlertLinker(include_process_access_sequences=False)
    lineage_only = entity_graph.copy()
    # Keep only deterministic process_lineage edges
    lineage_only.remove_edges_from(list(lineage_only.edges()))
    linker._link_process_lineage(lineage_only, ordered)

    ds = DisjointSet()
    for a in ordered:
        ds.make_set(a.alert_id)
    alert_map = {a.alert_id: a for a in ordered}
    window_s = window_min * 60
    for _, _, data in lineage_only.edges(data=True):
        ids = sorted((alert_map[i] for i in data.get("alert_ids", ()) if i in alert_map), key=lambda a: a.timestamp)
        for i in range(1, len(ids)):
            if (ids[i].timestamp - ids[i - 1].timestamp).total_seconds() <= window_s:
                ds.union(ids[i - 1].alert_id, ids[i].alert_id)
    return [
        sorted((alert_map[mid] for mid in members), key=lambda a: a.timestamp)
        for members in ds.components().values()
    ]


def _run_graph_based(alerts: list[Alert], window_min: int) -> list[list[Alert]]:
    resolver = EntityResolver()
    linker = AlertLinker()
    graph: nx.Graph = linker.link(resolver.build_entity_graph(alerts), alerts)
    # Use large gap timeout (no inactivity splitting) to test pure graph + window clustering
    return TemporalClusterer(window_minutes=window_min, gap_timeout_minutes=max(window_min * 10, 10080)).cluster(graph, alerts)


def _run_combined_aegis(
    alerts: list[Alert],
    creations: list[Creation],
    window_min: int,
    gap_min: int,
) -> list[list[Alert]]:
    cfg = AegisConfig(correlation=CorrelationConfig(window_minutes=window_min, gap_timeout_minutes=gap_min))
    incidents = CorrelationEngine(cfg).process(alerts, creations=creations)
    return [inc.alerts for inc in incidents]


def load_experiment_dataset(root: Path, dataset_id: str) -> tuple[str, list[Alert], list[Creation], list[list[str]] | None]:
    """Load a named fixture or benchmark dataset with optional ground truth."""
    fixtures = root / "tests" / "fixtures"

    if dataset_id == "benchmark_v1":
        raw = read_records(fixtures / "benchmark" / "v1" / "alerts.json")
        truth = json.loads((fixtures / "benchmark" / "v1" / "truth.json").read_text(encoding="utf-8"))
        alerts = sorted((Alert.from_dict(r) for r in raw if isinstance(r, dict)), key=lambda a: (a.timestamp, a.alert_id))
        return "Benchmark v1 (Labeled 8-Alert Multi-Case)", alerts, [], truth["groups"]

    if dataset_id == "full_attack_chain":
        raw = read_records(fixtures / "malicious" / "full_attack_chain.json")
        alerts, _ = normalize_records(raw, source="full-chain", input_kind="alerts")
        groups = [[a.alert_id for a in alerts]]
        return "Multi-Stage Attack Chain (20 Alerts)", alerts, [], groups

    if dataset_id == "mixed":
        mal_raw = read_records(fixtures / "malicious" / "full_attack_chain.json")
        ben_raw = read_records(fixtures / "benign" / "admin_powershell_session.json")
        mal_alerts, _ = normalize_records(mal_raw, source="mixed-mal", input_kind="alerts")
        ben_alerts, _ = normalize_records(ben_raw, source="mixed-ben", input_kind="alerts")
        combined = mal_alerts + ben_alerts
        groups = [[a.alert_id for a in mal_alerts], [a.alert_id for a in ben_alerts]]
        return "Mixed Campaign (20 Attack + 2 Benign Admin)", combined, [], groups

    if dataset_id == "otrf_sample":
        raw = read_records(fixtures / "public_datasets" / "otrf_attack_sample.json")
        creations: list[Creation] = []
        alerts, _ = normalize_records(raw, source="otrf-sample", input_kind="events", creations=creations)
        if not alerts:
            alerts = [Alert.from_dict(r) for r in raw if isinstance(r, dict)]
        return "OTRF Public Attack Sample", alerts, creations, None

    raise ValueError(f"Unknown dataset preset: {dataset_id}")


def run_correlation_experiment(
    *,
    dataset_name: str,
    alerts: list[Alert],
    creations: list[Creation] | None = None,
    ground_truth_groups: list[list[str]] | None = None,
    window_minutes: int = 30,
    gap_minutes: int = 10,
) -> dict[str, Any]:
    """Replay alerts through all 5 correlation strategies and measure speed, memory, and cluster accuracy."""
    creations_list = creations or []
    strategies = [
        ("time_based", "Time-Based Clustering", lambda: _run_time_based(alerts, window_minutes, gap_minutes)),
        ("entity_based", "Entity-Based Clustering", lambda: _run_entity_based(alerts, window_minutes, gap_minutes)),
        ("process_lineage", "Process Lineage Only", lambda: _run_process_lineage(alerts, window_minutes, gap_minutes)),
        ("graph_based", "Graph-Based (No Gap Split)", lambda: _run_graph_based(alerts, window_minutes)),
        ("combined_aegis", "Combined AEGIS Correlation", lambda: _run_combined_aegis(alerts, creations_list, window_minutes, gap_minutes)),
    ]

    comparison: list[dict[str, Any]] = []
    for key, label, fn in strategies:
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            clusters = fn()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        stats = _cluster_metrics(
            clusters,
            total_alerts=len(alerts),
            elapsed_ms=elapsed_ms,
            peak_kb=peak_bytes / 1024.0,
            ground_truth_groups=ground_truth_groups,
        )
        comparison.append({"strategy": key, "label": label, **stats})

    return {
        "dataset_name": dataset_name,
        "alert_count": len(alerts),
        "has_ground_truth": bool(ground_truth_groups),
        "ground_truth_incidents": len(ground_truth_groups) if ground_truth_groups else None,
        "window_minutes": window_minutes,
        "gap_minutes": gap_minutes,
        "strategies": comparison,
    }
