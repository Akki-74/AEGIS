# Recorded Windows telemetry evaluation

AEGIS replayed five Windows captures from Open Threat Research. The Dumpert recording motivated a change to how the engine links Sysmon process access events. The Empire and ProcDump captures were reserved for checking that change. The same 13 detection rules ran on all five captures. [Atomic recordings](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host) · [ProcDump recording](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/LSASS_campaign_02) · [Machine-readable replay](recording-results.json)

| Capture | Input events | Evaluated | LSASS rule alerts | All alerts | Cases before → after | False merge pairs before → after | False split pairs before → after |
|---|---:|---:|---:|---:|---:|---:|---:|
| Dumpert | 118 | 95 | 2 | 4 | 3 → 1 | 0 → 0 | 5 → 0 |
| PowerShell / COM+ services | 184 | 148 | 2 | 4 | 1 → 1 | 0 → 0 | 0 → 0 |
| RDP / Task Manager | 5,489 | 5,489 | 3 | 7 | 5 → 5 | 0 → 0 | 0 → 0 |
| Empire | 10,271 | 10,271 | 1 | 4 | 3 → 3 | 0 → 0 | 5 → 5 |
| ProcDump | 42,482 | 42,482 | 4 | 114 | 65 → 43 | 0 → 0 | 13 → 0 |

## Reproduce the run

From an installed checkout, use the first command to download and verify the archives. The second replays the cached copies offline. The local web app shows the saved result at `/metrics`. Each capture runs twice on identical alerts. One pass enables process access sequences and the other disables them. Both passes use a separate scope per capture, a 30-minute window and a 10-minute inactivity gap.

```sh
python -m aegis.eval.recordings --download --output reports/recording-results.json
python -m aegis.eval.recordings --output reports/recording-results.json
```

Each archive is pinned by revision and SHA-256. The report includes a digest of the parsed rule definitions, counts by rule, and the rule ID and one-based archive line number for each alert in each case. Raw telemetry stays in the local cache. The evaluation uses the same detection and correlation functions as the local workbench.

The adapter uses the endpoint's `Hostname` and prefers Sysmon's `UtcTime`. Where available it falls back to offset-qualified `TimeCreated` or the collector's `@timestamp`, which can lag the activity. The first two captures contain 59 Security events with only ambiguous local times. Those events are counted as exclusions.

## How pair errors were counted

The project review assigns 24 of the 133 matched lines to process episodes using process GUIDs and corroborating process-creation records. In the ProcDump capture the review covers six dump-related alerts and two browser alerts. The other 106 alerts in that capture are outside the review. These labels are project judgments. OTRF supplied the recordings. [Reviewed line numbers and rationale](../aegis/eval/recording_labels.json)

For each recording, compare every unordered pair of reviewed lines. Lines assigned to the same episode should be in one case. Lines from distinct episodes should be in separate cases. If a reviewed line stops firing or its alerts span multiple cases, count the affected pair as unscored. Of 37 same-episode pairs, the baseline split 23 and the updated engine split five. Both passes separated all 15 different-episode pairs.

In the Dumpert episode, lines 68 and 73 name a process as the access target. That same process then acts as the source on lines 51 and 53. The engine links each earlier alert to the nearest strictly later Sysmon Event 10 from that target within two seconds. The match requires valid instance GUIDs in the same environment, on the same host or asset, with matching boot scope. A common target alone supplies insufficient evidence. The graph records both alert IDs and the time difference as an inferred association.

In the Empire capture, process-creation records establish a common process tree, but the four alerts lack a qualifying target-to-source sequence. Five reviewed pairs still split. These recordings cover one target technique and lack exhaustive attack labels and a representative benign baseline. Deployment recall, false-positive rate and analyst time savings remain open measurements.

## Run a timed triage exercise

1. Prepare two comparable variants for each scenario and keep their answer keys hidden from participants. Record the expected initiating process and affected hosts before testing.
2. Give each analyst one variant as searchable events and the other through the AEGIS graph. Alternate method order and variant assignment between participants. Record the assignment and any assistance in the study notes.
3. Start the clock when the analyst receives the evidence. Record elapsed seconds when they submit the initiating process, then elapsed seconds from the same start when they submit the affected hosts. Give one point for the correct initiating process and one for the exact host set. Divide by two for the accuracy score.
4. Copy the empty CSV template into `reports/triage-trials.csv`. Use one row per participant, scenario pair and method. Use the same scenario name for both variants. The accepted method values are `manual_query` and `aegis_graph`. Report withdrawals and timeouts separately alongside the number of completed pairs. [Trial template](../examples/evaluation/triage-trials.csv)

```sh
python -m aegis.eval.ttt reports/triage-trials.csv
```

The summary gives completed trial counts, mean time at each checkpoint and mean accuracy by method. Speedup divides mean manual completion time by mean graph completion time across complete pairs. No participant observations have been collected for this release.
