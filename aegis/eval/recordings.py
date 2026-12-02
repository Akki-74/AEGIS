"""Replay pinned OTRF Windows event recordings through the standalone AEGIS engine."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from collections import Counter
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.request import urlopen
from zipfile import ZipFile

from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.creation import Creation
from aegis.correlate.linker import AlertLinker
from aegis.correlate.schema import Incident
from aegis.ingest.replay import load_rules, normalize_records

REVISION = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BASE = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{REVISION}/datasets"
COMPOUND = "metasploit_procdump_lsass_memory_dump"
HOLDOUT = "metasploit_comsvcs_lsass_memory_dump"
FOLDERS = {COMPOUND: "compound/LSASS_campaign_02", HOLDOUT: "compound/LSASS_campaign_03"}
ARCHIVES = {
    "cmd_lsass_memory_dumpert_syscalls": "a28dbf708685a80edfb0b3d2a00c9bf196dd394fc1d61a933878841f4872a7ed",
    "psh_lsass_memory_dump_comsvcs": "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae",
    "rdp_interactive_taskmanager_lsass_dump": "a7761e64c891162e949afebf367084a6dddd2f3dac7b91bce870fcf9f6206fba",
    "empire_over_pth_patch_lsass": "daee42bbd9f7c6265e5614ce468ec868a399ee03877456dd01ec34e3e06479e7",
    COMPOUND: "2b32f11b1465f49df8bb4040652b001e4bb8a92de6ae7e84c2977abe68273f04",
    HOLDOUT: "97a834cd72b0803d544c62cc45a41b18a4cc04a605735096be4bc5dad5e9fe7b",
}
TARGET = "T1003.001"


def archive_bytes(cache: Path, name: str, download: bool) -> bytes:
    path = cache / f"{name}.zip"
    if path.exists():
        content = path.read_bytes()
    elif download:
        folder = FOLDERS.get(name, "atomic/windows/credential_access/host")
        with urlopen(f"{BASE}/{folder}/{name}.zip", timeout=45) as response:
            content = response.read()
    else:
        raise ValueError(f"Missing {path}. Supply the archive or use --download.")
    if hashlib.sha256(content).hexdigest() != ARCHIVES[name]:
        raise ValueError(f"Checksum mismatch for {path.name}")
    if download and not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=cache) as staging:
            temp = Path(staging) / path.name
            temp.write_bytes(content)
            temp.replace(path)
    return content


def adapt(row: dict[str, Any], line: int) -> tuple[dict[str, Any], str]:
    # Sysmon explicitly defines UtcTime in UTC. Other unqualified clocks are ambiguous.
    for field in ("UtcTime", "TimeCreated", "@timestamp"):
        if not row.get(field):
            continue
        stamp = datetime.fromisoformat(row[field])
        if stamp.tzinfo is None:
            if field != "UtcTime":
                continue
            stamp = stamp.replace(tzinfo=UTC)
        return {
            **row, "raw_event": row, "timestamp": stamp.isoformat(), "Computer": row["Hostname"],
            "source_record_id": str(line), "SourceProcessGuid": row.get("SourceProcessGUID") or row.get("SourceProcessGuid"),
        }, field
    raise ValueError("Missing offset-aware timestamp or Sysmon UtcTime")


def case_members(incidents: list[Incident]) -> list[list[tuple[int, str]]]:
    return sorted(sorted((int(a.extra["source_record_id"]), a.rule_id) for a in case.alerts) for case in incidents)


def replay(name: str, content: bytes, rules: list[tuple[dict[str, Any], str]],
           labels: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    events = []
    clocks: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    total = 0
    with ZipFile(io.BytesIO(content)) as archive:
        member, = archive.namelist()
        with archive.open(member) as stream:
            for line, raw in enumerate(stream, 1):
                if not raw.strip():
                    continue
                total += 1
                try:
                    event, clock = adapt(json.loads(raw), line)
                except (ValueError, KeyError, TypeError) as exc:
                    skipped[str(exc)] += 1
                    continue
                events.append(event)
                clocks[clock] += 1
    creations: list[Creation] = []
    alerts, rejected = normalize_records(events, source=name, environment="otrf", input_kind="events", rules=rules, creations=creations)
    skipped.update(error["reason"] for error in rejected)
    incidents = CorrelationEngine().process(alerts, creations=creations)
    # The archive line and rule ID identify a firing across repeated replays.
    groups = case_members(incidents)
    result: dict[str, Any] = {
        "recording": name, "archive_sha256": ARCHIVES[name], "member": member, "records": total,
        "evaluated": total - sum(skipped.values()), "excluded": dict(skipped), "timestamp_fields": dict(clocks),
        "matched_records": len({a.extra["source_record_id"] for a in alerts}), "alerts": len(alerts),
        "alerts_by_rule": dict(sorted(Counter(a.rule_name for a in alerts).items())),
        "target_technique_alerts": sum(a.mitre_technique == TARGET for a in alerts),
        "cases": len(groups), "case_members": groups, "creation_records": len(creations),
    }
    if labels is not None:
        without = case_members(CorrelationEngine().process(alerts))
        if sorted(member for group in without for member in group) != sorted(member for group in groups for member in group):
            raise ValueError("Lineage changed the set of detected alerts")
        result["without_creation_records"] = {"cases": len(without), "reviewed_pairs": review_pairs(without, labels)}
        baseline = CorrelationEngine()
        baseline.linker = AlertLinker(include_process_access_sequences=False)
        previous = case_members(baseline.process(alerts))
        result["without_access_sequences"] = {"cases": len(previous), "reviewed_pairs": review_pairs(previous, labels)}
        result["reviewed_pairs"] = review_pairs(groups, labels)
    return result


def review_pairs(groups: list, labels: list[dict[str, Any]]) -> dict[str, int]:
    expected = {line: group for group, label in enumerate(labels) for line in label["lines"]}
    if len(expected) != sum(len(label["lines"]) for label in labels):
        raise ValueError("Each reviewed line must belong to exactly one process episode")
    actual: dict[int, set[int]] = {}
    for case, members in enumerate(groups):
        for line, _ in members:
            actual.setdefault(line, set()).add(case)
    counts = dict(correct_together=0, correct_separate=0, false_merges=0, false_splits=0, unscored=0)
    for a, b in combinations(expected, 2):
        if len(actual.get(a, set())) != 1 or len(actual.get(b, set())) != 1:
            counts["unscored"] += 1
        elif expected[a] == expected[b]:
            counts["correct_together" if actual[a] == actual[b] else "false_splits"] += 1
        else:
            counts["false_merges" if actual[a] == actual[b] else "correct_separate"] += 1
    return counts


def evaluate(cache: Path, download: bool = False) -> dict[str, Any]:
    rules = load_rules()
    definitions = json.dumps([rule for rule, _ in rules], sort_keys=True, default=str).encode()
    config = CorrelationEngine().config.correlation
    labels = json.loads(Path(__file__).with_name("recording_labels.json").read_text(encoding="utf-8"))
    recordings = []
    for name in ARCHIVES:
        result = replay(name, archive_bytes(cache, name, download), rules, labels[name])
        recordings.append(result)
    return {
        "upstream_revision": REVISION, "target_technique": TARGET, "rules": len(rules),
        "rule_definitions_sha256": hashlib.sha256(definitions).hexdigest(),
        "window_minutes": config.window_minutes, "gap_minutes": config.gap_timeout_minutes,
        "recordings": recordings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path("scratch/otrf"))
    parser.add_argument("--download", action="store_true", help="Fetch missing archives from the pinned upstream revision")
    parser.add_argument("--output", type=Path, help="Write the JSON report to a file")
    args = parser.parse_args()
    try:
        output = json.dumps(evaluate(args.cache, args.download), indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
