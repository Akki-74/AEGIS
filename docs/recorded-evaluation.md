# Recorded Windows telemetry evaluation

AEGIS replayed six Windows captures from Open Threat Research. The Empire recording motivated the use of process-creation records in correlation. Campaign 03 supplied a fresh test. The same 13 rules generated the same 245 alerts in both passes. [Atomic recordings](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host) · [Campaign 02](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/LSASS_campaign_02) · [Campaign 03](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/LSASS_campaign_03) · [Machine-readable results](recording-results.json)

| Capture | Evaluated / input events | Supporting creations | Alerts | Cases before → after | False merge pairs before → after | False split pairs before → after |
|---|---:|---:|---:|---:|---:|---:|
| Dumpert | 95 / 118 | 1 | 4 | 1 → 1 | 0 → 0 | 0 → 0 |
| PowerShell / COM+ services | 148 / 184 | 1 | 4 | 1 → 1 | 0 → 0 | 0 → 0 |
| RDP / Task Manager | 5,489 / 5,489 | 17 | 7 | 5 → 5 | 0 → 0 | 0 → 0 |
| Empire | 10,271 / 10,271 | 5 | 4 | 3 → 1 | 0 → 0 | 5 → 0 |
| ProcDump, Campaign 02 | 42,482 / 42,482 | 138 | 114 | 43 → 16 | 0 → 0 | 0 → 0 |
| COM+ services, Campaign 03 | 41,954 / 41,954 | 127 | 112 | 36 → 14 | 0 → 0 | 5 → 0 |

## Reproduce the run

From an installed checkout, the first command downloads the pinned archives and verifies their SHA-256 digests. The second replays the cache offline. Open `/metrics` in the local web app to see the saved comparison.

```sh
python -m aegis.eval.recordings --download --output reports/recording-results.json
python -m aegis.eval.recordings --output reports/recording-results.json
```

Each capture runs in its own scope with a 30-minute window and a 10-minute inactivity gap. Both passes enable process access sequences. Only the after column includes supporting process creations. A third pass preserves the earlier baseline with both features disabled. The evaluator checks that the before and after passes contain identical alert memberships when flattened across cases. The report records the rule digest, counts per rule, archive member names, rule IDs and one-based source line numbers.

The adapter uses the endpoint's `Hostname` and prefers Sysmon's `UtcTime`, then offset-qualified `TimeCreated` or collector `@timestamp`. Collector time can lag activity. The first two captures contain 59 excluded Security events with only ambiguous local times.

## Reading the pair results

The project review assigns 33 of the 244 matched input lines to process episodes using process GUIDs and corroborating creation records. Each unordered pair of reviewed lines within a capture is scored against those assignments. Grouping two different episodes is a false merge. Separating two lines in the same episode is a false split. A missing or ambiguous case assignment is unscored. OTRF supplied the recordings. The labels are project judgments. [Reviewed line numbers and rationale](../aegis/eval/recording_labels.json)

Across the first five captures, the four Empire alerts account for all five baseline false splits. Creation records 493 and 5104 identify children of the PowerShell instance observed in the alerts. Those records now explain why the four alerts belong together. All 15 reviewed cross-episode pairs in the original captures stay separate.

The fresh Campaign 03 review covers two browser records, three search-indexing records and four records involving a shell and its console. AEGIS groups all ten same-episode pairs and separates all 26 different-episode pairs. With supporting creations disabled, five same-episode pairs are split. Across the six recordings all 88 reviewed pairs are scorable.

Case counts include every alert, while pair errors cover only reviewed lines. Most links in the two large captures have yet to be adjudicated. These recordings cover one target technique and lack exhaustive event-level labels and a representative benign baseline. Deployment recall, false-positive rate and analyst time savings remain open measurements.

## Run a timed triage exercise

1. Prepare two comparable variants for each scenario and keep their answer keys hidden from participants. Record the expected initiating process and affected hosts before testing.
2. Give each analyst one variant as searchable events and the other through the AEGIS graph. Alternate method order and variant assignment between participants. Record the assignment and any assistance in the study notes.
3. Start the clock when the analyst receives the evidence. Record elapsed seconds when they submit the initiating process, then elapsed seconds from the same start when they submit the affected hosts. Give one point for the correct initiating process and one for the exact host set. Divide by two for the accuracy score.
4. Copy the empty CSV template into `reports/triage-trials.csv`. Use one row per participant, scenario pair and method. Use the same scenario name for both variants. The accepted method values are `manual_query` and `aegis_graph`. Report withdrawals and timeouts separately alongside the number of completed pairs. [Trial template](../examples/evaluation/triage-trials.csv)

```sh
python -m aegis.eval.ttt reports/triage-trials.csv
```

The summary gives completed trial counts, mean time at each checkpoint and mean accuracy by method. Speedup divides mean manual completion time by mean graph completion time across complete pairs. No participant observations have been collected for this release.
