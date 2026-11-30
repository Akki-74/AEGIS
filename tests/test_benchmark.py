import json
import random
from dataclasses import replace
from datetime import timedelta
from itertools import combinations

import networkx as nx

from aegis.correlate.schema import Alert
from aegis.correlate.windowing import TemporalClusterer
from aegis.eval.benchmark import LAB, dense_session, evaluate, render_markdown


def test_benchmark_matches_committed_report():
    result = evaluate()
    assert result["methods"]["Time only"]["membership"]["extra"] == 20
    assert result["methods"]["AEGIS"]["evidence"]["matched"] >= 4
    assert result["methods"]["AEGIS"]["membership"]["extra"] == 0
    report = LAB.parents[3] / "docs" / "benchmark.md"
    assert report.read_text(encoding="utf-8") == render_markdown(result)


def test_dense_session_checks_each_adjacent_pair_once():
    stats = dense_session(1000)
    assert stats["groups"] == 1
    assert stats["candidate_checks"] == 999
    assert stats["all_pairs"] == 499500


def test_sorted_neighbors_preserve_all_pair_components():
    first = Alert.from_dict(json.loads((LAB / "alerts.json").read_text(encoding="utf-8"))[0])
    rng = random.Random(8274)
    alerts = [replace(first, alert_id=str(i), timestamp=first.timestamp + timedelta(minutes=rng.randrange(120)))
              for i in range(80)]
    by_id = {a.alert_id: a for a in alerts}
    graph = nx.Graph()
    for edge_id in range(18):
        ids = rng.sample(list(by_id), rng.randrange(0, 20)) + ["absent"]
        graph.add_edge(0, edge_id + 1, alert_ids=set(ids), exclude_from_hard_clustering=edge_id % 3 == 0)
    for minutes in [0, 1, 10, 30]:
        reference = nx.Graph()
        reference.add_nodes_from(by_id)
        for _, _, data in graph.edges(data=True):
            if data["exclude_from_hard_clustering"]:
                continue
            for left, right in combinations(data["alert_ids"] & by_id.keys(), 2):
                if abs(by_id[left].timestamp - by_id[right].timestamp) <= timedelta(minutes=minutes):
                    reference.add_edge(left, right)
        groups = TemporalClusterer(minutes, gap_timeout_minutes=240).cluster(graph, alerts)
        assert {frozenset(a.alert_id for a in group) for group in groups} == {
            frozenset(group) for group in nx.connected_components(reference)
        }
