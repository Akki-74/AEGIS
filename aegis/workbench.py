"""Transactional replay, case and analyst-note storage."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from aegis.cases import case_bundle, fingerprint
from aegis.ingest.replay import normalize_records
from aegis.revisions import SCHEMA, migrate, reconcile, save_revision
from aegis.config import AegisConfig
from aegis.correlate.creation import Creation


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CaseStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or os.environ.get("AEGIS_DB", "reports/workbench.sqlite3"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS cases (
                id TEXT PRIMARY KEY, snapshot TEXT NOT NULL, score REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, actor TEXT NOT NULL,
                source TEXT NOT NULL, settings TEXT NOT NULL, rejected TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS run_cases (
                run_id TEXT REFERENCES runs(id), case_id TEXT REFERENCES cases(id),
                PRIMARY KEY(run_id, case_id));
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                created_at TEXT NOT NULL, actor TEXT NOT NULL, message TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, actor TEXT NOT NULL,
                action TEXT NOT NULL, resource TEXT NOT NULL);
            """ + SCHEMA)
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS feed_identity (id INTEGER PRIMARY KEY CHECK(id=1), uuid TEXT NOT NULL)")
                db.execute("INSERT OR IGNORE INTO feed_identity VALUES (1,?)", (uuid.uuid4().hex,))
                migrate(db, utc_now())

    def feed_id(self) -> str:
        with closing(self.connect()) as db:
            return db.execute("SELECT uuid FROM feed_identity WHERE id=1").fetchone()[0]

    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def replay(self, records: list, *, source="file", environment="default", input_kind="alerts",
               config: AegisConfig | None = None, actor="cli") -> dict:
        config = config or AegisConfig()
        creations: list[Creation] = []
        incoming, rejected = normalize_records(records, source=source, environment=environment, input_kind=input_kind, creations=creations)
        run_id, now = uuid.uuid4().hex, utc_now()
        settings = {"environment": environment, "input_kind": input_kind,
                    "correlation": asdict(config.correlation), "scoring": asdict(config.scoring)}
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stats = {"strategy": "empty", "alerts_processed": 0}
            cases = reconcile(db, incoming, settings, config, now, actor, creations, stats)
            db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)",
                       (run_id, now, actor, source, json.dumps(settings), json.dumps(rejected)))
            for case in cases:
                cid = case["incident_id"]
                db.execute("INSERT INTO run_cases VALUES (?, ?)", (run_id, cid))
                db.execute("INSERT INTO run_versions VALUES (?,?,?)", (run_id, cid, case["revision"]))
            db.execute("INSERT INTO audit(created_at,actor,action,resource) VALUES (?,?,?,?)",
                       (now, actor, "replay", run_id))
        return {"run_id": run_id, "incidents": cases, "rejected": rejected, "correlation_work": stats}

    def incidents(self) -> list:
        with closing(self.connect()) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT snapshot FROM cases WHERE id NOT IN (SELECT id FROM investigations WHERE merged_into IS NOT NULL) ORDER BY score DESC,id")]

    def bundle(self, cid: str, revision: int | None = None) -> dict | None:
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            if revision is not None:
                row = db.execute("SELECT snapshot,notes FROM revisions WHERE case_id=? AND revision=?",
                                 (cid, revision)).fetchone()
                return case_bundle(json.loads(row["snapshot"]), json.loads(row["notes"])) if row else None
            cid = self.canonical_id(db, cid)
            row = db.execute("SELECT snapshot FROM cases WHERE id=?", (cid,)).fetchone()
            if row is None:
                return None
            notes = [dict(r) for r in db.execute(
                "SELECT created_at,actor,message FROM notes WHERE case_id=? ORDER BY id", (cid,))]
        return case_bundle(json.loads(row[0]), notes)

    def add_note(self, cid: str, actor: str, message: str) -> dict | None:
        now = utc_now()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cid = self.canonical_id(db, cid)
            if not db.execute("SELECT 1 FROM cases WHERE id=?", (cid,)).fetchone():
                return None
            db.execute("INSERT INTO notes(case_id,created_at,actor,message) VALUES (?,?,?,?)",
                       (cid, now, actor, message))
            db.execute("INSERT INTO audit(created_at,actor,action,resource) VALUES (?,?,?,?)",
                       (now, actor, "note", cid))
        return {"created_at": now, "actor": actor, "message": message}

    @staticmethod
    def canonical_id(db, cid):
        row = db.execute("SELECT merged_into FROM investigations WHERE id=?", (cid,)).fetchone()
        return row[0] if row and row[0] else cid

    def changes(self, after=0, cid=None, limit=100):
        query = "SELECT sequence,case_id,revision,created_at,actor,kind,delta FROM revisions WHERE sequence>?"
        args = [after]
        if cid is not None:
            query += " AND case_id=?"
            args.append(cid)
        with closing(self.connect()) as db:
            rows = db.execute(query + " ORDER BY sequence LIMIT ?", (*args, limit))
            return [{**dict(row), "schema_version": 1, "delta": json.loads(row["delta"])} for row in rows]

    def enrich(self, cid, observation, actor):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cid = self.canonical_id(db, cid)
            row = db.execute("SELECT snapshot FROM cases WHERE id=?", (cid,)).fetchone()
            if not row:
                return None
            case = json.loads(row[0])
            nodes = (case.get("evidence_graph") or {}).get("nodes", [])
            if not any(n["data"]["id"] == observation["entity_id"] for n in nodes):
                raise ValueError("Entity does not belong to this case")
            observations = case.get("entity_context", [])
            if observation not in observations:
                updated = {**case, "entity_context": sorted([*observations, observation], key=fingerprint)}
                save_revision(db, updated, case, utc_now(), actor, "enriched", observation=observation)
                return updated["revision"]
            return case["revision"]

    def run(self, run_id: str) -> dict | None:
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if not row:
                return None
            result = dict(row)
            result["settings"] = json.loads(row["settings"])
            result["rejected"] = json.loads(row["rejected"])
            result["incident_ids"] = [r[0] for r in db.execute(
                "SELECT case_id FROM run_cases WHERE run_id=? ORDER BY case_id", (run_id,))]
            result["case_revisions"] = dict(db.execute(
                "SELECT case_id,revision FROM run_versions WHERE run_id=?", (run_id,)))
            return result

    def history(self) -> list:
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500")]

    def record(self, actor: str, action: str, resource: str):
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO audit(created_at,actor,action,resource) VALUES (?,?,?,?)",
                       (utc_now(), actor, action, resource))

