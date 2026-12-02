"""Import sourced inventory attributes and deliver redacted, versioned case tickets."""
from __future__ import annotations

import json
import os
import sqlite3
import ssl
from collections import defaultdict
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

import click

from aegis.cases import redacted_summary
from aegis.ingest.replay import read_records
from aegis.ingest.search import _RefuseRedirect
from aegis.workbench import CaseStore


def observation(data):
    keys = ("entity_id", "source", "observed_at", "attribute", "value")
    if not all(isinstance(data.get(k), str) and 0 < len(data[k].strip()) <= 1024 for k in keys):
        raise ValueError("Supply entity_id, source, observed_at, attribute, and value as strings.")
    row = {k: data[k].strip() for k in keys}
    timestamp = datetime.fromisoformat(row["observed_at"])
    if timestamp.utcoffset() is None:
        raise ValueError("Observation time requires a UTC offset")
    row["observed_at"] = timestamp.astimezone(UTC).isoformat()
    return row


def import_inventory(store, rows):
    observations = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("attributes"), dict) or not row["attributes"]:
            raise ValueError("Inventory rows require an attributes object")
        for key, value in row["attributes"].items():
            observations.append(observation({**row, "attribute": key, "value": value}))
    targets = defaultdict(set)
    for case in store.incidents():
        for node in case["evidence_graph"]["nodes"]:
            targets[node["data"]["id"]].add(case["incident_id"])
    matched, unmatched = set(), set()
    for item in observations:
        ids = targets[item["entity_id"]]
        if not ids:
            unmatched.add(item["entity_id"])
        for cid in sorted(ids):
            store.enrich(cid, item, "inventory-import")
            matched.add(cid)
    return {"observations": len(observations), "matched_cases": len(matched), "unmatched_entities": sorted(unmatched)}


def deliver_tickets(store, destination: Path, webhook: str | None = None, limit: int = 100, ca_file=None):
    if not 1 <= limit <= 10000:
        raise ValueError("Ticket limit must be between 1 and 10000")
    if webhook:
        url = urlsplit(webhook)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("Supply an HTTPS webhook without embedded credentials, query, or fragment")
        opener = build_opener(_RefuseRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    if destination.resolve() == store.path.resolve():
        raise ValueError("Use a separate database for the ticket destination")
    destination.parent.mkdir(parents=True, exist_ok=True)
    feed = store.feed_id()
    sink = webhook or "local"
    sent = 0
    with closing(sqlite3.connect(destination, timeout=30)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS ticket_cursor (
                feed TEXT, sink TEXT, sequence INTEGER NOT NULL, PRIMARY KEY(feed,sink));
            CREATE TABLE IF NOT EXISTS tickets (
                feed TEXT, case_id TEXT, revision INTEGER, payload TEXT NOT NULL, PRIMARY KEY(feed,case_id));
        """)
        # Each remote acknowledgement advances one cursor. Concurrent invocations
        # serialize delivery without holding a lock on the investigation database.
        while sent < limit:
            with db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT sequence FROM ticket_cursor WHERE feed=? AND sink=?", (feed, sink)).fetchone()
                cursor = row[0] if row else 0
                events = store.changes(after=cursor, limit=1)
                if not events:
                    break
                event = events[0]
                cid, rev, seq = event["case_id"], event["revision"], event["sequence"]
                case = store.bundle(cid, rev)["incident"]
                payload = {"schema_version": 1, "ticket_id": f"{feed}/{cid}", "case_id": cid, "revision": rev,
                           "sequence": seq, "kind": event["kind"], "merged_into": case.get("merged_into"),
                           "summary": redacted_summary(case)}
                body = json.dumps(payload, sort_keys=True)
                if webhook:
                    headers = {"Content-Type": "application/json", "Idempotency-Key": f"{feed}-{seq}"}
                    if token := os.getenv("AEGIS_TICKET_TOKEN"):
                        headers["Authorization"] = "Bearer " + token
                    req = Request(webhook, body.encode(), headers, method="POST")
                    with opener.open(req, timeout=15) as response:
                        if not 200 <= response.status < 300:
                            raise ValueError(f"Ticket receiver returned HTTP {response.status}")
                db.execute("""INSERT INTO tickets VALUES (?,?,?,?) ON CONFLICT(feed,case_id) DO UPDATE
                            SET revision=excluded.revision,payload=excluded.payload WHERE excluded.revision>tickets.revision""",
                           (feed, cid, rev, body))
                db.execute("INSERT OR REPLACE INTO ticket_cursor VALUES (?,?,?)", (feed, sink, seq))
                cursor = seq
                sent += 1
    return {"delivered": sent, "cursor": cursor, "destination": str(destination)}


@click.command("inventory-import")
@click.argument("path", type=click.Path(path_type=Path, exists=True, dir_okay=False))
def inventory_import(path):
    """Attach network and cloud inventory attributes to matching local case entities."""
    try:
        click.echo(json.dumps(import_inventory(CaseStore(), read_records(path))))
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc


@click.command("tickets-sync")
@click.option("--destination", type=click.Path(path_type=Path), default=Path("reports/tickets.sqlite3"), show_default=True)
@click.option("--webhook", help="Optional HTTPS receiver supporting Idempotency-Key.")
@click.option("--ca-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--limit", type=click.IntRange(1, 10000), default=100)
def tickets_sync(destination, webhook, limit, ca_file):
    """Apply case revisions to a local ticket mirror and optionally an HTTPS receiver."""
    try:
        click.echo(json.dumps(deliver_tickets(CaseStore(), destination, webhook, limit, ca_file)))
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
