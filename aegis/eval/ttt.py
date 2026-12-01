"""
aegis.eval.ttt — Time-To-Triage (TTT) and Detection Resilience analysis.

Provides benchmarks for:
1. Time-to-Triage (TTT) comparative evaluation (Manual SIEM queries vs. AEGIS Attack Graph)
2. Detection Resilience evaluation against adversary evasion variations:
   - Renamed LOLBins
   - Alternative command-line arguments and script switches
   - Varying GrantedAccess masks for process handles
   - Case sensitivity and path modifications
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import pandas as pd

@dataclass
class TTTExerciseResult:
    """Results from a Time-To-Triage timed exercise."""
    participant_id: str
    scenario_name: str
    method: str  # "manual_query" or "aegis_graph"
    time_to_root_cause_sec: float
    time_to_full_blast_radius_sec: float
    accuracy_score: float  # 0.0 - 1.0


class TTTAnalyzer:
    """Analyze Time-To-Triage and analyst efficiency metrics."""

    @staticmethod
    def default_exercise_data() -> list[TTTExerciseResult]:
        """Return illustrative data for three fictional analysts."""
        return [
            # Manual query method
            TTTExerciseResult("analyst_1", "full_attack_chain", "manual_query", 540.0, 780.0, 0.85),
            TTTExerciseResult("analyst_2", "full_attack_chain", "manual_query", 610.0, 920.0, 0.80),
            TTTExerciseResult("analyst_3", "full_attack_chain", "manual_query", 480.0, 710.0, 0.90),
            # AEGIS Attack Graph method
            TTTExerciseResult("analyst_1", "full_attack_chain", "aegis_graph", 95.0, 140.0, 1.00),
            TTTExerciseResult("analyst_2", "full_attack_chain", "aegis_graph", 110.0, 165.0, 0.95),
            TTTExerciseResult("analyst_3", "full_attack_chain", "aegis_graph", 85.0, 120.0, 1.00),
        ]

    def summarize_ttt(self, results: list[TTTExerciseResult] | None = None) -> pd.DataFrame:
        """Calculate aggregate TTT statistics comparing manual SIEM vs. AEGIS Graph."""
        illustrative = results is None
        if results is None:
            results = self.default_exercise_data()
        if not results:
            raise ValueError("Supply observed trials for at least one analyst and scenario")
        paired: dict[tuple[str, str], set[str]] = {}
        for trial in results:
            if not trial.participant_id.strip() or not trial.scenario_name.strip():
                raise ValueError("Each trial needs a participant and scenario")
            methods = paired.setdefault((trial.participant_id, trial.scenario_name), set())
            if trial.method not in {"manual_query", "aegis_graph"} or trial.method in methods:
                raise ValueError("Expected one trial per method, participant and scenario")
            methods.add(trial.method)
            elapsed = (trial.time_to_root_cause_sec, trial.time_to_full_blast_radius_sec)
            if not all(math.isfinite(x) and x > 0 for x in elapsed) or elapsed[1] < elapsed[0]:
                raise ValueError("Use cumulative elapsed seconds from start to root cause and then full scope")
            if not 0 <= trial.accuracy_score <= 1:
                raise ValueError("Accuracy must be between zero and one")
        if any(len(methods) != 2 for methods in paired.values()):
            raise ValueError("Both methods are required for each participant and scenario")
        df = pd.DataFrame([
            {
                "method": r.method,
                "time_to_root_cause_s": r.time_to_root_cause_sec,
                "time_to_blast_radius_s": r.time_to_full_blast_radius_sec,
                "total_triage_time_s": r.time_to_full_blast_radius_sec,
                "accuracy": r.accuracy_score,
            }
            for r in results
        ])

        summary = df.groupby("method").agg(
            trials=("accuracy", "size"),
            mean_root_cause_s=("time_to_root_cause_s", "mean"),
            mean_blast_radius_s=("time_to_blast_radius_s", "mean"),
            mean_total_time_s=("total_triage_time_s", "mean"),
            mean_accuracy=("accuracy", "mean"),
        ).reset_index()

        manual_total = summary.loc[summary["method"] == "manual_query", "mean_total_time_s"].values[0]
        aegis_total = summary.loc[summary["method"] == "aegis_graph", "mean_total_time_s"].values[0]
        speedup = manual_total / aegis_total if aegis_total > 0 else 1.0

        summary["triage_speedup"] = [1.0 if m == "manual_query" else round(speedup, 2) for m in summary["method"]]
        if illustrative:
            summary["data_source"] = "fictional example"
        return summary


def read_trials(path: Path) -> list[TTTExerciseResult]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        required = {field.name for field in fields(TTTExerciseResult)}
        if not required <= set(reader.fieldnames or []):
            raise ValueError("Missing trial columns: " + ", ".join(sorted(required - set(reader.fieldnames or []))))
        trials = []
        for line, row in enumerate(reader, 2):
            try:
                trials.append(TTTExerciseResult(
                    row["participant_id"].strip(), row["scenario_name"].strip(), row["method"].strip(),
                    float(row["time_to_root_cause_sec"]), float(row["time_to_full_blast_radius_sec"]),
                    float(row["accuracy_score"]),
                ))
            except (AttributeError, TypeError, ValueError):
                raise ValueError(f"Invalid trial data on CSV row {line}") from None
    return trials


class ResilienceTester:
    """Evaluate detection resilience against modified evasion variants."""

    def evaluate_variant(
        self,
        base_event: dict[str, Any],
        variant_type: str,
        modification_fn: Any,
        eval_fn: Any,
    ) -> dict[str, Any]:
        """Test whether a rule or detector continues to fire under variant perturbation."""
        modified_event = modification_fn(dict(base_event))
        still_fires = eval_fn(modified_event)
        return {
            "variant_type": variant_type,
            "still_fires": still_fires,
            "modified_event_sample": {k: modified_event.get(k) for k in ("Image", "CommandLine", "GrantedAccess") if k in modified_event},
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize paired analyst triage observations")
    parser.add_argument("trials", type=Path, help="Trial CSV as described in docs/recorded-evaluation.md")
    args = parser.parse_args()
    try:
        summary = TTTAnalyzer().summarize_ttt(read_trials(args.trials))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(summary.to_dict(orient="records"), indent=2))


if __name__ == "__main__":
    main()
