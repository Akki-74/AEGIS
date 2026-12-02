"""Score reviewed Windows events and collect paired, timed investigation trials."""
from __future__ import annotations

import json
import sqlite3
from time import perf_counter
from collections import Counter
from contextlib import closing
from pathlib import Path

import click
import yaml

from aegis.eval.ttt import TTTAnalyzer, TTTExerciseResult
from aegis.cases import fingerprint
from aegis.ingest.replay import RULES, load_rules, normalize_records, read_records


def fixture_reviews():
    folder = RULES.parent / "tests/fixtures/rules"
    for path in sorted(RULES.rglob("*.yml")):
        rid = yaml.safe_load(path.read_bytes())["id"]
        for label in ("positive", "negative"):
            ref = f"{path.stem}_{label}"
            event = json.loads((folder / f"{ref}.json").read_text(encoding="utf8"))
            # Atomic fixtures omit collector metadata. Add only replay envelope fields.
            yield {"event": {"Computer": "fixture", "timestamp": "2025-01-01T00:00:00Z", **event,
                             "source_record_id": ref}, "labels": {rid: label}}


def score_reviews(rows):
    rules = load_rules()
    counts: dict[str, Counter] = {r["id"]: Counter() for r, _ in rules}
    events, reviewed = [], {}
    for item in rows:
        if not isinstance(item, dict) or not isinstance(item.get("event"), dict):
            raise ValueError("Expected an event object and a labels mapping for each row")
        event, labels = item["event"], item.get("labels")
        ref = event.get("source_record_id")
        if not isinstance(ref, str) or not ref.strip() or ref != ref.strip() or ref in reviewed:
            raise ValueError("Every event needs a unique nonempty source_record_id")
        if not isinstance(labels, dict) or not labels or any(
                rid not in counts or label not in ("negative", "positive") for rid, label in labels.items()):
            raise ValueError("Use positive or negative labels keyed by known rule IDs")
        reviewed[ref] = labels
        events.append(event)
    if not events:
        raise ValueError("Provide at least one reviewed event")
    alerts, rejected = normalize_records(events, input_kind="events", rules=rules)
    if rejected:
        raise ValueError(f"Invalid reviewed telemetry: {rejected}")
    fired = {(a.extra["source_record_id"], a.rule_id) for a in alerts}
    for ref, labels in reviewed.items():
        for rid, label in labels.items():
            key = ("tp" if label == "positive" else "fp") if (ref, rid) in fired else ("fn" if label == "positive" else "tn")
            counts[rid][key] += 1

    def metrics(c):
        negatives, positives = c["tn"] + c["fp"], c["tp"] + c["fn"]
        return {**{key: c[key] for key in ("tp", "fn", "fp", "tn")},
                "false_positive_rate": c["fp"] / negatives if negatives else None,
                "recall": c["tp"] / positives if positives else None}

    return {"events": len(events), "micro": metrics(sum(counts.values(), Counter())),
            "by_rule": {rid: metrics(c) for rid, c in counts.items() if c},
            "unreviewed_firings": sum(rid not in reviewed[ref] for ref, rid in fired)}


@click.command("measure-rules")
@click.option("--corpus", type=click.Path(path_type=Path, exists=True, dir_okay=False))
def measure_rules(corpus):
    """Measure recall and false positives on explicit event/rule judgments."""
    try:
        output = score_reviews(read_records(corpus) if corpus else fixture_reviews())
        click.echo(json.dumps({"source": str(corpus) if corpus else "synthetic_rule_fixtures", **output}, indent=2))
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@click.command("triage-trial")
@click.option("--database", required=True, type=click.Path(path_type=Path))
@click.option("--participant", required=True)
@click.option("--scenario", required=True, help="Matched scenario pair name.")
@click.option("--method", required=True, type=click.Choice(["manual_query", "aegis_graph"]))
@click.option("--answer-key", required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False))
def triage_trial(database, participant, scenario, method, answer_key):
    """Time an analyst from evidence release to their two submitted answers."""
    try:
        key = json.loads(answer_key.read_text(encoding="utf-8-sig"))
        root, hosts = key["root_process"], key["affected_hosts"]
        if not isinstance(root, str) or not root.strip() or not isinstance(hosts, list) or not hosts or not all(
                isinstance(h, str) and h.strip() for h in hosts):
            raise ValueError("Answer key needs root_process and a nonempty affected_hosts array")
        if not participant.strip() or not scenario.strip():
            raise ValueError("Participant and scenario must be nonempty")
        database.parent.mkdir(exist_ok=True, parents=True)
        with closing(sqlite3.connect(database)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS trials(participant TEXT, scenario TEXT, method TEXT,
                       root_seconds REAL, scope_seconds REAL, accuracy REAL,
                       PRIMARY KEY(participant,scenario,method))""")
            db.execute("""CREATE TABLE IF NOT EXISTS submissions(participant TEXT, scenario TEXT, method TEXT,
                       process_answer TEXT, host_answer TEXT, answer_key_sha256 TEXT,
                       PRIMARY KEY(participant,scenario,method))""")
            identity = (participant.strip(), scenario.strip(), method)
            if db.execute("SELECT 1 FROM trials WHERE participant=? AND scenario=? AND method=?", identity).fetchone():
                raise ValueError("This trial is already recorded")
            click.confirm("Start the clock and open the assigned evidence?", abort=True)
            start = perf_counter()
            answer = click.prompt("Initiating process")
            root_seconds = perf_counter() - start
            scope = click.prompt("Affected hosts, comma-separated")
            scope_seconds = perf_counter() - start
            correct_root = answer.strip().casefold() == root.strip().casefold()
            correct_scope = {h.strip().casefold() for h in scope.split(",")} == {h.strip().casefold() for h in hosts}
            with db:
                db.execute("INSERT INTO trials VALUES (?,?,?,?,?,?)", (*identity, root_seconds, scope_seconds,
                                                                       (correct_root + correct_scope) / 2))
                db.execute("INSERT INTO submissions VALUES (?,?,?,?,?,?)", (*identity, answer, scope, fingerprint(key)))
        click.echo("Completed trial recorded.")
    except (OSError, sqlite3.Error, TypeError, KeyError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@click.command("triage-summary")
@click.argument("database", type=click.Path(path_type=Path, exists=True, dir_okay=False))
def triage_summary(database):
    """Compare times and accuracy for completed pairs from the trial recorder."""
    try:
        with closing(sqlite3.connect(database)) as db:
            rows = [TTTExerciseResult(*r) for r in db.execute(
                "SELECT participant,scenario,method,root_seconds,scope_seconds,accuracy FROM trials")]
        by_pair = Counter((r.participant_id, r.scenario_name) for r in rows)
        paired = [r for r in rows if by_pair[r.participant_id, r.scenario_name] == 2]
        results = TTTAnalyzer().summarize_ttt(paired).to_dict(orient="records") if paired else []
        click.echo(json.dumps({"completed_pairs": len(paired)//2, "unpaired_trials": len(rows)-len(paired),
                               "methods": results}, indent=2))
    except (ValueError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
