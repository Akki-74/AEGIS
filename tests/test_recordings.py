import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

from aegis.eval import recordings
from aegis.eval.ttt import TTTAnalyzer, read_trials
from aegis.ingest.replay import load_rules


def test_archive_replay_tracks_source_lines_and_missing_clocks(tmp_path, monkeypatch):
    event = {
        "Hostname": "endpoint", "host": "collector", "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 10, "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010",
        "TimeCreated": "2020-10-19 01:00:00", "UtcTime": "2020-10-19 02:00:00", "SourceProcessGUID": "guid-1",
    }
    adapted, field = recordings.adapt(event, 1)
    assert field == "UtcTime" and adapted["timestamp"].endswith("+00:00")
    assert (adapted["Computer"], adapted["SourceProcessGuid"]) == ("endpoint", "guid-1")
    assert adapted["raw_event"] == event
    missing_clock = {k: v for k, v in event.items() if k != "UtcTime"}
    content = io.BytesIO()
    with ZipFile(content, "w") as archive:
        archive.writestr("events.json", json.dumps(missing_clock) + "\n\n" + json.dumps(event))
    data = content.getvalue()
    path = tmp_path / "fixture.zip"
    path.write_bytes(data)
    monkeypatch.setitem(recordings.ARCHIVES, "fixture", hashlib.sha256(data).hexdigest())
    report = recordings.replay("fixture", recordings.archive_bytes(tmp_path, "fixture", False), load_rules(),
                               labels=[{"lines": [3]}])
    assert (report["records"], report["evaluated"], report["target_technique_alerts"]) == (2, 1, 1)
    assert report["cases"] == 1 and report["case_members"][0][0][0] == 3
    assert report["without_access_sequences"] == {"cases": 1, "reviewed_pairs": report["reviewed_pairs"]}
    path.write_bytes(data + b"!")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        recordings.archive_bytes(tmp_path, "fixture", False)


def test_reviewed_pairs_account_for_missing_and_ambiguous_membership():
    groups = [[(1, "a"), (3, "a"), (5, "a")], [(2, "a"), (5, "b")]]
    counts = recordings.review_pairs(groups, [{"lines": [1, 2]}, {"lines": [3, 4, 5]}])
    assert counts == dict(correct_together=0, correct_separate=1, false_merges=1, false_splits=1, unscored=7)


def test_trial_csv_requires_observations_and_uses_cumulative_time(tmp_path):
    template = Path(__file__).resolve().parents[1] / "examples/evaluation/triage-trials.csv"
    header = template.read_text().strip() + "\n"
    path = tmp_path / "trials.csv"
    analyzer = TTTAnalyzer()
    with pytest.raises(ValueError, match="observed trials"):
        analyzer.summarize_ttt(read_trials(template))
    manual = "p1,pair1,manual_query,10,30,1\n"
    path.write_text(header + manual)
    with pytest.raises(ValueError, match="Both methods"):
        analyzer.summarize_ttt(read_trials(path))
    path.write_text(header + manual + "p1,pair1,aegis_graph,5,15,0.5\n")
    summary = analyzer.summarize_ttt(read_trials(path)).set_index("method")
    assert summary.at["aegis_graph", "triage_speedup"] == 2
    assert summary.at["manual_query", "mean_total_time_s"] == 30
    assert summary.at["aegis_graph", "mean_accuracy"] == 0.5
