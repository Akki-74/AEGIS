"""Immutable evidence revisions and an ordered, transaction-local change feed."""
from __future__ import annotations

import json
import uuid
from collections import Counter, defaultdict
from dataclasses import asdict
from aegis.correlate.creation import Creation, process_scope

from aegis.cases import fingerprint
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.entity_resolution import EntityResolver
from aegis.correlate.schema import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS indexed_scopes(scope TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS correlation_keys(
    scope TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY(scope,kind,value));
CREATE TABLE IF NOT EXISTS process_creations (
    scope TEXT NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, observation TEXT NOT NULL,
    PRIMARY KEY(scope,source,ref));
CREATE INDEX IF NOT EXISTS creations_by_host ON process_creations(scope,json_extract(observation,'$.host'));
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY REFERENCES cases(id), scope TEXT NOT NULL, merged_into TEXT);
CREATE TABLE IF NOT EXISTS run_versions (
    run_id TEXT REFERENCES runs(id), case_id TEXT REFERENCES cases(id), revision INTEGER NOT NULL,
    PRIMARY KEY(run_id,case_id));
CREATE INDEX IF NOT EXISTS investigation_scope ON investigations(scope,merged_into);
CREATE TABLE IF NOT EXISTS revisions (
    sequence INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    revision INTEGER NOT NULL, created_at TEXT NOT NULL, actor TEXT NOT NULL,
    kind TEXT NOT NULL, snapshot TEXT NOT NULL, delta TEXT NOT NULL, notes TEXT NOT NULL,
    UNIQUE(case_id,revision));
"""


def scope_key(settings):
    return fingerprint([settings["environment"], settings["correlation"], settings["scoring"]])


def alert_ids(case):
    return {a["alert_id"] for a in case.get("alerts", [])}


def relationships(case):
    edges = (case.get("evidence_graph") or {}).get("edges", [])
    return {(data["source"], data["target"], data["link_type"]): data["evidence_records"]
            for edge in edges for data in [edge["data"]]}


def save_revision(db, case, previous, now, actor, kind, **metadata):
    cid = case["incident_id"]
    revision = previous.get("revision", 0) + 1
    case["revision"] = revision
    before, after = relationships(previous), relationships(case)
    delta = {"added_alert_ids": sorted(alert_ids(case) - alert_ids(previous)),
             "removed_alert_ids": sorted(alert_ids(previous) - alert_ids(case)),
             "added_relationships": sorted(after.keys() - before.keys()), "removed_relationships": sorted(before.keys() - after.keys()),
             "changed_relationships": sorted(k for k in before.keys() & after.keys() if before[k] != after[k]),
             **metadata}
    encoded = json.dumps(case)
    db.execute("""INSERT INTO cases VALUES (?,?,?) ON CONFLICT(id) DO UPDATE
                  SET snapshot=excluded.snapshot,score=excluded.score""", (cid, encoded, case["score"]))
    notes = [dict(r) for r in db.execute(
        "SELECT actor,created_at,message FROM notes WHERE case_id=? ORDER BY id", (cid,))]
    db.execute("""INSERT INTO revisions(case_id,revision,created_at,actor,kind,snapshot,delta,notes)
                  VALUES (?,?,?,?,?,?,?,?)""",
               (cid, revision, now, actor, kind, encoded, json.dumps(delta), json.dumps(notes)))


def migrate(db, now):
    """Keep the URLs and evidence of investigations saved by earlier releases."""
    rows = db.execute("""SELECT c.snapshot,r.settings FROM cases c JOIN run_cases rc ON rc.case_id=c.id
        JOIN runs r ON r.id=rc.run_id WHERE NOT EXISTS
        (SELECT 1 FROM investigations i WHERE i.id=c.id) GROUP BY c.id""").fetchall()
    for row in rows:
        case = json.loads(row["snapshot"])
        db.execute("INSERT INTO investigations VALUES (?,?,NULL)",
                   (case["incident_id"], scope_key(json.loads(row["settings"]))))
        case.setdefault("entity_context", [])
        save_revision(db, case, {}, now, "migration", "imported")
        db.execute("INSERT OR IGNORE INTO run_versions SELECT run_id,case_id,1 FROM run_cases WHERE case_id=?",
                   (case["incident_id"],))


def _keys(alerts):
    entities = EntityResolver().resolve(alerts)
    keys = {(e.entity_type.value, e.entity_id) for e in entities}
    keys.update(("alert_id", a.alert_id) for a in alerts)
    keys.update(("creation_host", process_scope(a)[1]) for a in alerts)
    return keys


def reconcile(db, incoming, settings, config, now, actor, creations=(), stats=None):
    if not incoming and not creations:
        return []
    scope = scope_key(settings)
    keys = _keys(incoming)
    keys.update(("creation_host", creation.host) for creation in creations)
    indexed = db.execute("SELECT 1 FROM indexed_scopes WHERE scope=?", (scope,)).fetchone()
    # A reused alert ID or a creation on an already indexed host may change prior cases.
    disjoint = bool(indexed and not any(
        db.execute("SELECT 1 FROM correlation_keys WHERE scope=? AND kind=? AND value=?",
                   (scope, kind, value)).fetchone() for kind, value in keys))
    for row in creations:
        encoded = json.dumps(asdict(row), sort_keys=True)
        key = (scope, row.source, row.source_record_id)
        added = db.execute("INSERT OR IGNORE INTO process_creations VALUES (?,?,?,?)", (*key, encoded))
        if not added.rowcount:
            old_row = db.execute("SELECT observation FROM process_creations WHERE scope=? AND source=? AND ref=?", key).fetchone()
            if old_row[0] != encoded:
                raise ValueError("Conflicting process creation for source record " + row.source_record_id)
    if disjoint:
        hosts = {str(a.extra.get("asset_id") or a.hostname).strip().casefold() for a in incoming}
        creation_rows = (row for host in hosts for row in db.execute(
            "SELECT observation FROM process_creations WHERE scope=? AND json_extract(observation,'$.host')=?",
            (scope, host)))
    else:
        creation_rows = iter(db.execute("SELECT observation FROM process_creations WHERE scope=?", (scope,)))
    retained_creations = [Creation(**json.loads(row[0])) for row in creation_rows]
    previous = {} if disjoint else {r["id"]: json.loads(r["snapshot"]) for r in db.execute(
        """SELECT c.id,c.snapshot FROM cases c JOIN investigations i ON i.id=c.id
           WHERE i.scope=? AND i.merged_into IS NULL ORDER BY c.rowid""", (scope,))}
    owners = defaultdict(set)
    retained = {}
    for cid, case in previous.items():
        for record in case["alerts"]:
            aid = record["alert_id"]
            owners[aid].add(cid)
            retained[aid] = record
    touched = set()
    for alert in incoming:
        aid = alert.alert_id
        record = alert.to_dict()
        if aid in retained and retained[aid] != record:
            raise ValueError("Stored alert conflicts with incoming source record: " + aid)
        retained[aid] = record
        touched.add(aid)
    inputs = [Alert.from_dict(r) for r in retained.values()]
    if not indexed:
        keys.update(_keys(inputs))
        db.execute("INSERT INTO indexed_scopes VALUES (?)", (scope,))
    db.executemany("INSERT OR IGNORE INTO correlation_keys VALUES (?,?,?)",
                   ((scope, kind, value) for kind, value in keys))
    if stats is not None:
        stats.update(strategy="disjoint_batch" if disjoint else "scope_rebuild", alerts_processed=len(inputs))
    clusters = CorrelationEngine(config).process(inputs, creations=retained_creations)
    items = [c.to_dict() for c in clusters]
    memberships = [alert_ids(c) for c in items]

    # A split retains the old URL on the largest overlapping component.
    # A merge keeps the oldest of the assigned investigations.
    assignments: dict[int, list[str]] = defaultdict(list)
    component = {aid: i for i, ids in enumerate(memberships) for aid in ids}
    tie_breakers = [min(ids) for ids in memberships]
    for cid, old in previous.items():
        overlaps = Counter(component[aid] for aid in alert_ids(old))
        index = max(overlaps, key=lambda i: (overlaps[i], tie_breakers[i]))
        assignments[index].append(cid)

    result = []
    for idx, case in enumerate(items):
        ids = memberships[idx]
        assigned = assignments[idx]
        cid = assigned[0] if assigned else uuid.uuid4().hex
        case["incident_id"] = cid
        old = previous.get(cid, {})
        context = {}
        entity_ids = {n["data"]["id"] for n in case["evidence_graph"]["nodes"]}
        for prior in sorted({owner for aid in ids for owner in owners[aid]}):
            for observation in previous[prior].get("entity_context", []):
                if observation["entity_id"] in entity_ids:
                    context[fingerprint(observation)] = observation
        case["entity_context"] = [context[k] for k in sorted(context)]
        for merged in assigned[1:]:
            db.execute("UPDATE investigations SET merged_into=? WHERE id=? OR merged_into=?", (cid, merged, merged))
            db.execute("UPDATE notes SET case_id=? WHERE case_id=?", (cid, merged))
            save_revision(db, {**previous[merged], "merged_into": cid}, previous[merged], now,
                          actor, "merged", merged_into=cid)
        unchanged = {k:v for k,v in old.items() if k != "revision"} == case
        if unchanged:
            case = old
        else:
            save_revision(db, case, old, now, actor, "updated" if old else "created",
                          merged_case_ids=assigned[1:])
            if not old:
                db.execute("INSERT INTO investigations VALUES (?,?,NULL)", (cid, scope))
        if touched & ids or not unchanged:
            result.append(case)
    return sorted(result, key=lambda i: (-i["score"], i["incident_id"]))

