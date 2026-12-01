import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from aegis.cli import main
from aegis.eval.comparison import EXAMPLES, compare_rules, load_dataset
from aegis.web.app import create_app

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "rules/execution/suspicious_powershell_scriptblock.yml"
CANDIDATE = EXAMPLES / "candidate.yml"


@pytest.mark.parametrize(("split", "prefix"), [("development", "dev"), ("held-out", "eval")])
def test_noise_removed_and_lineage_preserved(split, prefix):
    data = load_dataset(EXAMPLES / f"{split}.json")
    report = compare_rules(BASE.read_text(encoding="utf8"), CANDIDATE.read_text(), data)
    residual = int(split == "held-out")
    assert report["metrics"]["baseline"] == {"tp": 1, "fp": 1 + residual, "tn": 1, "fn": 0}
    assert report["metrics"]["candidate"] == {"tp": 1, "fp": residual, "tn": 2, "fn": 0}
    assert report["records"][prefix+"-03"]["change"] == "lost_match"
    assert report["records"][prefix+"-05"]["label"] == "ambiguous"
    assert any(lk["type"] == "process_lineage" and lk["records"] == [prefix+"-01", prefix+"-02"]
               for lk in report["links"]["retained"])
    assert any(b["record_ids"] == [prefix+"-01", prefix+"-02"] for b in report["cases"]["candidate"])


def test_candidate_can_break_lineage_and_add_false_positive():
    base = BASE.read_text(encoding="utf8")
    candidate = yaml.safe_load(base)
    candidate["detection"] = {"selection": {"ScriptBlockText": "Get-Process"}, "condition": "selection"}
    report = compare_rules(base, yaml.safe_dump(candidate), load_dataset(EXAMPLES / "development.json"))
    assert report["records"]["dev-04"]["change"] == "new_match"
    assert report["metrics"]["candidate"]["fn"] == 1
    assert any(link["type"] == "process_lineage" for link in report["links"]["removed"])


def test_cli_api_agreement_and_isolation(tmp_path):
    client = create_app(test_config={"TESTING": True, "AEGIS_DB": tmp_path/"cases.db"}).test_client()
    candidate = CANDIDATE.read_text()
    rule_id = yaml.safe_load(candidate)["id"]
    assert client.get("/rule-comparison").status_code == 200
    result = client.post("/api/v1/rules/compare", json={"rule_id": rule_id, "candidate": candidate,
                                                       "dataset": "development"})
    assert result.status_code == 200
    cli = CliRunner().invoke(main, ["rules", "compare", "--baseline", str(BASE), "--candidate",
                                    str(CANDIDATE), "--dataset", str(EXAMPLES/"development.json")])
    assert cli.exit_code == 0
    assert json.loads(cli.output) == result.json
    assert client.get("/api/v1/cases").json["incidents"] == []
    assert client.get("/api/v1/audit").json["entries"] == []
    invalid = yaml.safe_load(candidate)
    invalid["detection"]["condition"] = "selection_event or unknown_selection"
    assert client.post("/api/v1/rules/compare", json={
        "rule_id": rule_id, "candidate": yaml.safe_dump(invalid), "dataset": "development"}).status_code == 400
    data = load_dataset(EXAMPLES/"development.json")
    data["records"].append(data["records"][0])
    with pytest.raises(ValueError, match="unique"):
        compare_rules(candidate, candidate, data)

