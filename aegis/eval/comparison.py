"""Compare two versions of a local Sigma rule without writing investigation state."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import yaml

from aegis.cases import case_bundle, fingerprint
from aegis.config import AegisConfig
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.schema import Severity
from aegis.eval.rule_evaluator import parse_condition
from aegis.ingest.replay import load_rules, normalize_records
from aegis.correlate.creation import Creation

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "rule-tuning"
LABELS = {"positive", "benign", "ambiguous", "context"}


def parse_rule(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 65536:
        raise ValueError("Supply a YAML rule up to 64 KiB")
    try:
        if any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(text)):
            raise ValueError("YAML aliases are unsupported in comparison rules")
        rule = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError("Invalid rule YAML") from exc
    if not isinstance(rule, dict) or not all(isinstance(rule.get(k), str) and rule[k].strip()
                                             for k in ("id", "title", "level")):
        raise ValueError("A rule requires id, title and level")
    Severity(rule["level"])
    source = rule.get("logsource")
    if not isinstance(source, dict) or source.get("product") != "windows":
        raise ValueError("The replay engine supports Windows logsources")
    supported_categories = ("ps_script", "process_access", "process_creation", "create_remote_thread", "process_tampering")
    if source.get("service") != "security" and source.get("category") not in supported_categories:
        raise ValueError("Unsupported Windows logsource for local comparison")
    if not isinstance(rule.get("tags", []), list) or not all(isinstance(t, str) for t in rule.get("tags", [])):
        raise ValueError("Rule tags must be a list of strings")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        raise ValueError("Expected a detection mapping with a boolean condition")
    for name, selection in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str) or not name.isidentifier() or not isinstance(selection, dict) or not selection:
            raise ValueError("Each named selection must be a nonempty field mapping")
        for key, value in selection.items():
            if not isinstance(key, str) or key.partition("|")[2] not in {"", "contains", "startswith", "endswith"}:
                raise ValueError(f"Unsupported field modifier in {key}")
            values = value if isinstance(value, list) else [value]
            if not values or not all(isinstance(v, (str, int, float)) for v in values):
                raise ValueError("Use scalar field values or a list of alternatives")
            if any(isinstance(v, str) and ("*" in v or "?" in v) for v in values):
                raise ValueError("Wildcard patterns are unsupported by local replay")
    parse_condition(detection["condition"], tuple(k for k in detection if k != "condition"))
    return rule


def simulate(rule, version, fixed_rules, events, config):
    creations: list[Creation] = []
    alerts, rejected = normalize_records(events, source="rule-comparison", input_kind="events",
                                        rules=[*fixed_rules, (rule, version)], creations=creations)
    if rejected:
        raise ValueError(f"Invalid event at record {rejected[0]['record']}: {rejected[0]['reason']}")
    matched = {a.extra["source_record_id"] for a in alerts if a.rule_id == rule["id"]}
    cases = []
    links = set()
    for inc in CorrelationEngine(config).process(alerts, creations=creations):
        refs = {a.alert_id: a.extra["source_record_id"] for a in inc.alerts}
        snapshot = inc.to_dict()
        del snapshot["incident_id"]
        snapshot["incident_id"] = fingerprint(snapshot)[:32]
        bundle = case_bundle(snapshot, [])
        bundle["record_ids"] = sorted(set(refs.values()))
        cases.append(bundle)
        for edge in bundle["graph"]["edges"]:
            data = edge["data"]
            for proof in data["evidence_records"]:
                support = tuple(sorted({refs[i] for i in proof["alert_ids"]}))
                links.add((data["source"], data["target"], proof["link_type"], support))
    return matched, sorted(cases, key=lambda c: c["record_ids"]), links


def compare_rules(baseline_yaml: str, candidate_yaml: str, dataset: dict, config: AegisConfig | None = None) -> dict:
    baseline, candidate = map(parse_rule, (baseline_yaml, candidate_yaml))
    if baseline["id"] != candidate["id"]:
        raise ValueError("Both versions must have the same rule ID")
    if not isinstance(dataset, dict) or dataset.get("target_rule_id") != baseline["id"]:
        raise ValueError("Dataset target_rule_id must match the selected rule")
    rows = dataset.get("records")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 500:
        raise ValueError("Supply a labeled corpus of 1 to 500 events")
    events = []
    results = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("event"), dict):
            raise ValueError("Expected records containing label and event")
        event = row["event"]
        ref = event.get("source_record_id")
        label = row.get("label")
        if not isinstance(ref, str) or not ref or ref != ref.strip() or ref in results:
            raise ValueError("Every event requires a unique, nonempty source_record_id")
        if not isinstance(label, str) or label not in LABELS:
            raise ValueError("Use positive, benign, ambiguous or context labels")
        events.append(event)
        results[ref] = {"label": label, "event": event}
    fixed = [(r, version) for r, version in load_rules() if r["id"] != baseline["id"]]
    config = config or AegisConfig()
    before, old_cases, old_links = simulate(baseline, fingerprint(baseline_yaml), fixed, events, config)
    after, new_cases, new_links = simulate(candidate, fingerprint(candidate_yaml), fixed, events, config)
    metrics = {}
    for version, matched in (("baseline", before), ("candidate", after)):
        counts = dict.fromkeys(("tp", "fp", "tn", "fn"), 0)
        for ref, row in results.items():
            hit = ref in matched
            row[version] = hit
            if row["label"] == "positive":
                counts["tp" if hit else "fn"] += 1
            elif row["label"] == "benign":
                counts["fp" if hit else "tn"] += 1
        metrics[version] = counts
    for row in results.values():
        row["change"] = { (True, True): "still_matched", (False, False): "still_unmatched",
                          (False, True): "new_match", (True, False): "lost_match"}[row["baseline"], row["candidate"]]
    def evidence(items):
        return [{"source": u, "target": v, "type": kind, "records": list(refs)}
                for u, v, kind, refs in sorted(items)]
    return {"schema_version": 1, "rule_id": baseline["id"], "dataset_digest": fingerprint(dataset),
            "rule_versions": {"baseline": fingerprint(baseline_yaml), "candidate": fingerprint(candidate_yaml)},
            "settings": {"correlation": asdict(config.correlation), "scoring": asdict(config.scoring)},
            "fixed_rules": {r["id"]: version for r, version in fixed},
            "metrics": metrics, "records": results, "cases": {"baseline": old_cases, "candidate": new_cases},
            "links": {"added": evidence(new_links-old_links), "removed": evidence(old_links-new_links),
                      "retained": evidence(old_links & new_links)}}


def load_dataset(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))

