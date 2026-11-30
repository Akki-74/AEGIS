"""Reproduce the labeled incident benchmark and the dense-edge clustering measurement."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
import tracemalloc
from dataclasses import replace
from datetime import timedelta
from itertools import combinations
from pathlib import Path
from typing import Any

import networkx as nx

from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.schema import Alert
from aegis.correlate.windowing import TemporalClusterer

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
LAB = FIXTURES / "benchmark" / "v1"
Pair = tuple[str, str]


def _pairs(groups: list[list[str]]) -> set[Pair]:
    return {pair for group in groups for pair in combinations(sorted(group), 2)}


def _scores(actual: set[Pair], expected: set[Pair]) -> dict[str, int | float | None]:
    matches = len(actual & expected)
    return {
        "matched": matches,
        "extra": len(actual - expected),
        "missed": len(expected - actual),
        "precision": round(matches / len(actual), 4) if actual else None,
        "recall": round(matches / len(expected), 4) if expected else None,
    }


def _load_alerts(path: Path) -> list[Alert]:
    return [Alert.from_dict(row) for row in json.loads(path.read_text(encoding="utf-8"))]


def evaluate(fixtures: Path = FIXTURES) -> dict[str, Any]:
    lab = fixtures / "benchmark" / "v1"
    truth = json.loads((lab / "truth.json").read_text(encoding="utf-8"))
    alerts = sorted(_load_alerts(lab / "alerts.json"), key=lambda a: (a.timestamp, a.alert_id))
    groups = truth["groups"]
    expected_members = [aid for group in groups for aid in group]
    if sorted(expected_members) != sorted({a.alert_id for a in alerts}) or len(expected_members) != len(alerts):
        raise ValueError("Each alert ID must have exactly one adjudicated incident.")
    expected_links = _pairs(truth["evidence_pairs"])
    expected_pairs = _pairs(groups)
    if not expected_links <= expected_pairs:
        raise ValueError("Every adjudicated evidence link must connect two alerts in one case.")

    window, gap = truth["window_minutes"], truth["gap_minutes"]
    engine = CorrelationEngine()
    engine.clusterer = TemporalClusterer(window, gap)
    graph = engine.linker.link(engine.resolver.build_entity_graph(alerts), alerts)
    clusters = engine.clusterer.cluster(graph, alerts)
    actual_pairs = _pairs([[a.alert_id for a in group] for group in clusters])
    actual_links = _pairs([
        [evidence["source_alert_id"], evidence["target_alert_id"]]
        for _, _, data in graph.edges(data=True)
        for evidence in data.get("evidence_records", [])
        if evidence["source_alert_id"] != evidence["target_alert_id"]
    ])

    # Baseline links every time-proximate pair and splits groups on inactivity.
    time_groups: list[list[str]] = []
    for idx, alert in enumerate(alerts):
        if idx == 0 or alert.timestamp - alerts[idx - 1].timestamp > timedelta(minutes=min(window, gap)):
            time_groups.append([])
        time_groups[-1].append(alert.alert_id)
    time_links = _pairs([
        [a.alert_id, b.alert_id] for a, b in combinations(alerts, 2)
        if b.timestamp - a.timestamp <= timedelta(minutes=window)
    ])

    full = _load_alerts(fixtures / "malicious" / "full_attack_chain.json")
    admin = _load_alerts(fixtures / "benign" / "admin_powershell_session.json")
    replays = {}
    for name, records in (("Full chain", full), ("Full chain and admin", full + admin)):
        count = len(engine.process(records))
        replays[name] = {"records": len(records), "incidents": count, "compression": round(len(records) / count, 2)}

    sensitivity = {}
    for duration in (15, 30, 60, 120):
        varied = TemporalClusterer(duration, gap)
        varied_groups = varied.cluster(graph, alerts)
        pairs = _pairs([[a.alert_id for a in group] for group in varied_groups])
        sensitivity[duration] = {"incidents": len(varied_groups), "membership": _scores(pairs, expected_pairs)}

    return {
        "dataset_version": truth["version"],
        "input_sha256": hashlib.sha256((lab / "alerts.json").read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "window_minutes": window, "gap_minutes": gap,
        "records": len(alerts), "labeled_incidents": len(groups), "labeled_links": len(expected_links),
        "methods": {
            "AEGIS": {"incidents": len(clusters), "membership": _scores(actual_pairs, expected_pairs),
                      "evidence": _scores(actual_links, expected_links)},
            "Time only": {"incidents": len(time_groups), "membership": _scores(_pairs(time_groups), expected_pairs),
                          "evidence": _scores(time_links, expected_links)},
        },
        "replays": replays, "sensitivity": sensitivity,
    }


def dense_session(records: int) -> dict[str, int | float]:
    """Time and trace Python allocations during clustering on one populated edge."""
    if records < 2:
        raise ValueError("The dense session needs at least two records.")
    sample = _load_alerts(LAB / "alerts.json")[0]
    alerts = [replace(sample, alert_id=str(i), timestamp=sample.timestamp + timedelta(milliseconds=i))
              for i in range(records)]
    graph = nx.Graph()
    graph.add_edge("host", "session", alert_ids={a.alert_id for a in alerts})
    clusterer = TemporalClusterer()
    tracemalloc.start()
    try:
        started = time.perf_counter()
        groups = clusterer.cluster(graph, alerts)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {"records": records, "groups": len(groups), "all_pairs": records * (records - 1) // 2,
            "candidate_checks": clusterer.last_candidate_count, "peak_allocated_bytes": peak,
            "elapsed_seconds": round(elapsed, 4)}


def render_markdown(result: dict[str, Any]) -> str:
    lines = [
        "# Correlation benchmark",
        "",
        f"Synthetic replay v{result['dataset_version']} contains {result['records']} alerts, "
        f"{result['labeled_incidents']} adjudicated cases and {result['labeled_links']} evidence links. "
        f"The correlation window is {result['window_minutes']} minutes with a {result['gap_minutes']}-minute inactivity gap.",
        "",
        "| Method | Incidents | False merge pairs | False split pairs | Extra links | Missed links | Link precision | Link recall |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, method in result["methods"].items():
        membership, evidence = method["membership"], method["evidence"]
        lines.append(f"| {name} | {method['incidents']} | {membership['extra']} | {membership['missed']} "
                     f"| {evidence['extra']} | {evidence['missed']} | {evidence['precision']:.1%} | {evidence['recall']:.1%} |")
    lines.extend(["", "| Legacy fixture replay | Records | Incidents | Compression ratio |", "|---|---:|---:|---:|"])
    for name, replay in result["replays"].items():
        lines.append(f"| {name} | {replay['records']} | {replay['incidents']} | {replay['compression']:g} to 1 |")
    lines.append("\nSee [methodology](methodology.md) for data provenance, definitions and reproduction commands.")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dense", type=int, metavar="RECORDS", help="Measure one populated graph edge")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.dense is not None and (args.dense < 2 or args.format != "json"):
        parser.error("--dense needs at least two records and JSON output")
    result = evaluate()
    if args.dense is not None:
        result["dense_session"] = dense_session(args.dense)
    output = render_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
