"""Run a labeled search-import pilot with a durable checkpoint and case database."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from pathlib import Path

import click

from aegis.ingest.replay import read_records
from aegis.ingest.search import SearchSource
from aegis.workbench import CaseStore

ROOT = Path(__file__).resolve().parents[2]


class FixtureSearch(SearchSource):
    """Serve exported documents in ingestion order through the production cursor reader."""

    def __init__(self, index, records):
        super().__init__("https://fixture.invalid", index)
        self.hits = [{"_index": index, "_id": ref, "_source": event, "sort": [n, ref]}
                     for n, (ref, event) in enumerate(records.items())]

    def _search(self, body):
        after = body.get("search_after", [])
        return [hit for hit in self.hits if hit["sort"] > after][:body["size"]]


def run_pilot(source_factory, records, labels, directory, batch_size):
    index = labels["index"]
    source_records = {json.dumps([index, ref], separators=(",", ":")): {**event, "source_record_id":
                      json.dumps([index, ref], separators=(",", ":"))} for ref, event in records.items()}
    checkpoint, database = directory / "checkpoint.sqlite3", directory / "cases.sqlite3"
    if checkpoint.exists() or database.exists():
        raise ValueError("Choose a fresh pilot directory so results cover exactly this recording")
    directory.mkdir(exist_ok=True, parents=True)
    seen: set[str] = set()
    batches = 0
    retried = False
    while True:
        adapter, store = source_factory(), CaseStore(database)
        rows, cursor = adapter.read(checkpoint, limit=batch_size)
        if not rows:
            break
        refs = {row["source_record_id"] for row in rows}
        if seen & refs or len(refs) != len(rows) or any(source_records.get(row["source_record_id"]) != row for row in rows):
            raise ValueError("Search results differ from the original labeled export")
        result = store.replay(rows, input_kind="events", environment="pilot", source=adapter.source)
        if result["rejected"]:
            raise ValueError(f"Pilot contains rejected records: {result['rejected']}")
        if result["incidents"] and not retried:
            # Simulate stopping after the evidence transaction and before acknowledging its cursor.
            adapter, store = source_factory(), CaseStore(database)
            retry_rows, retry_cursor = adapter.read(checkpoint, limit=batch_size)
            if retry_rows != rows or retry_cursor != cursor:
                raise ValueError("The unacknowledged batch changed after restart")
            snapshots = store.incidents()
            retry = store.replay(retry_rows, input_kind="events", environment="pilot", source=adapter.source)
            if store.incidents() != snapshots or retry["rejected"]:
                raise ValueError("Retry changed case IDs, evidence or revisions")
            retried = True
        adapter.commit(checkpoint, cursor)
        seen.update(refs)
        batches += 1
    if seen != source_records.keys():
        raise ValueError("The source does not contain all labeled export records")
    cases = CaseStore(database).incidents()
    membership = []
    supporting = []
    for case in cases:
        group = []
        for a in case["alerts"]:
            ref = a["extra"]["source_record_id"]
            original = source_records[ref]
            if a["raw_event"] != original.get("raw_event", original):
                raise ValueError("Retained alert evidence differs from the source export")
            group.append([json.loads(ref)[1], a["rule_id"]])
        membership.append(sorted(group))
        refs = {json.loads(proof["supporting_record"]["source_record_id"])[1]
                for edge in case["evidence_graph"]["edges"] for proof in edge["data"]["evidence_records"]
                if "supporting_record" in proof}
        supporting.append(sorted(refs))
    observed = sorted(zip(membership, supporting, strict=True))
    expected = sorted((sorted(group["alerts"]), sorted(group["supporting_records"])) for group in labels["cases"])
    if observed != expected:
        raise ValueError(f"Case membership or creation evidence differs from labels: {observed}")
    return {"records_verified": len(seen), "committed_batches": batches, "retry_verified": retried,
            "alerts_verified": sum(map(len, membership)), "cases_verified": len(cases), "state_directory": str(directory)}


@click.command("pilot")
@click.option("--records", type=click.Path(path_type=Path), default=ROOT / "examples/replay/process-tree.json")
@click.option("--labels", type=click.Path(path_type=Path), default=ROOT / "examples/evaluation/pilot-labels.json")
@click.option("--endpoint", help="Dedicated HTTPS search index endpoint. Omit for an offline fixture run.")
@click.option("--ca-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--batch-size", type=click.IntRange(1, 10000), default=1, show_default=True)
@click.option("--state-dir", type=click.Path(path_type=Path))
def pilot(records, labels, endpoint, ca_file, batch_size, state_dir):
    """Compare resumed search imports with the original records and analyst labels."""
    try:
        data = read_records(records)
        docs = {row["source_record_id"]: row for row in data}
        if not docs or len(docs) != len(data) or not all(isinstance(ref, str) and ref for ref in docs):
            raise ValueError("Every export row needs a distinct, nonempty source_record_id equal to its document ID")
        truth = json.loads(labels.read_text(encoding="utf-8-sig"))
        index = truth["index"]
        if not state_dir:
            Path("reports").mkdir(exist_ok=True)
            state_dir = Path(tempfile.mkdtemp(prefix="pilot-", dir="reports"))

        def source_factory():
            if not endpoint:
                return FixtureSearch(index, docs)
            return SearchSource(endpoint, index, ca_file=ca_file, api_key=os.getenv("AEGIS_SEARCH_API_KEY"),
                                bearer_token=os.getenv("AEGIS_SEARCH_BEARER_TOKEN"))

        output = run_pilot(source_factory, docs, truth, state_dir, batch_size)
        click.echo(json.dumps({"mode": "live_search" if endpoint else "offline_fixture", **output}, indent=2))
    except (OSError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
