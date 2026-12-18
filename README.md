# AEGIS — Automated Event Graph & Incident Synthesis

AEGIS is an investigation workbench for Windows and Active Directory telemetry. It groups related alerts into cases and keeps the records that explain each relationship. An analyst can open a case, follow a process lineage across events, inspect an inferred connection between hosts, and export the evidence behind a decision.

The project grew out of a practical detection-engineering question. When several alerts arrive close together, which belong to the same incident? A shared account or timestamp can connect unrelated administrative work to suspicious activity. AEGIS uses process, session, host, and network evidence to make those grouping decisions inspectable.

[Private hosted workbench](https://aegis-incident-workbench.helpfulwalrus1.chatgpt.site) · [Local setup](#run-locally) · [Integration contracts](docs/integrations.md) · [Benchmark results](docs/benchmark.md)

## Run locally

Use Python 3.11 or newer and run the commands from the root of a cloned checkout. The included fixtures let you complete an investigation without a SIEM connection.

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m aegis.cli web
```

**macOS or Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m aegis.cli web
```

The server opens the [local workbench](http://127.0.0.1:5000/workbench/). To use a different port, add `--port 5050` to the web command. Press **Ctrl+C** to stop it. The remaining Python examples assume the virtual environment is active. On Windows you can keep using `.\.venv\Scripts\python.exe` in place of `python`.

## Investigate your first case

1. Open **Import data**. Choose the normalized-alert input type and select [the eight-record benchmark fixture](tests/fixtures/benchmark/v1/alerts.json). Click **Import data**. With the default settings, the run produces four cases.
2. Open the first case. Under **Summary**, inspect the hosts, accounts, time range, and contributions to its risk score. Under **Timeline**, follow the detections in event-time order.
3. Open **Evidence map**, select a relationship, and expand its source records. A process-lineage link and an inferred network hop have different supporting observations. The edge details explain the link and show the time difference.
4. Add a finding under **Notes**, return to the queue, and reopen the case. Replaying the same input with the same settings preserves the case identity and its notes.
5. Export a full bundle to move the investigation between workbenches. Choose a redacted summary when the recipient only needs severity, counts, score, and technique IDs. Full bundles include original telemetry and analyst notes.

## Choose a deployment

| Capability | Hosted Site | Local Python application |
|---|---|---|
| Investigation | Browser workbench with synthetic examples, imports, evidence views, notes, and exports | Same workbench backed by Flask, plus the [operations console](http://127.0.0.1:5000/dashboard) for rules, metrics, sessions, and response-plan previews |
| Replay | A browser worker runs the packaged Python engine. The first replay downloads the pinned Pyodide runtime and dependencies | Python runs the engine on the workstation or application server |
| Persistence | Cases and notes stay in that browser profile. Export bundles before clearing site data or switching devices | SQLite stores replay settings, rejected rows, incident snapshots, notes, and audit entries |
| Integrations | File import and bundle exchange | Files, versioned HTTP API, CLI, and read-only Elasticsearch or OpenSearch imports |

The local database defaults to `reports/workbench.sqlite3`. Set `AEGIS_DB` to an absolute path to share one database between CLI and web processes launched from different directories. Loopback access is the default. For a shared instance, create a password-hash file with `python -m aegis.cli create-login analyst accounts.json`, set `AEGIS_USERS_FILE` to its absolute path, and serve Flask behind HTTPS with a production WSGI server. Keep the credential file and case database outside version control.

## How correlation works

```mermaid
flowchart LR
    A[Windows events] --> B[Sigma evaluation]
    B --> C[Normalized alerts]
    D[SIEM detections] --> C
    C --> E[Entity resolution]
    E --> F[Evidence graph]
    F --> G[Temporal clustering]
    G --> H[Scored incident snapshot]
    H --> I[Investigation and export]
```

- **Normalization.** Replay accepts JSON arrays, JSON Lines, and versioned record envelopes. The normalizer validates event time, preserves source references, and derives stable alert IDs from the environment, source, record reference, and rule. Invalid records are reported with their positions and reasons.
- **Detection.** In event mode, AEGIS evaluates the supported Sigma detection logic against Windows records. The 13 bundled rules cover behaviors including suspicious PowerShell execution, credential access, process tampering, and network logons. Alert mode accepts detections already produced upstream. [Rule library](rules) · [Positive and negative fixtures](tests/fixtures/rules)
- **Identity and evidence.** Process and logon identifiers are scoped using environment, asset, and boot information when supplied. The linker records the source alerts, reason, time difference, and relationship type. Missing identity fields and inferred associations matter when interpreting the graph. [Correlation implementation](aegis/correlate)
- **Grouping and priority.** The clusterer joins related alerts inside a configurable time window and splits groups across inactivity gaps. Defaults are 30 minutes and 10 minutes respectively. Kill-chain progression, technique diversity, privilege indicators, and asset criticality contribute to the score. The workbench exposes their contributions for review.
- **Case history.** Each local replay records a run and correlates evidence across imports in the same environment and policy. Open **Revisions** on a saved case to inspect the changes and download earlier evidence snapshots. Notes stay attached to the investigation. Recommended response playbooks produce reviewable plans and recovery guidance. [Playbooks](aegis/playbooks)

## Work from the command line

Run a labeled replay, persist it, and write an incident file for graph rendering.

```bash
python -m aegis.cli correlate run --input tests/fixtures/benchmark/v1/alerts.json --source file --environment default --output reports/replay.json
python -m aegis.cli graph build --input reports/replay.json --output reports/replay.html
```

To run detection before correlation, pass `--input-kind events`. For example, the bundled public-dataset sample exercises the event-to-alert path.

```bash
python -m aegis.cli correlate run --input tests/fixtures/public_datasets/otrf_attack_sample.json --input-kind events
python -m aegis.cli rules validate --rules-dir rules
python -m aegis.cli rules compile --rules-dir rules --backend elasticsearch
```

Use `python -m aegis.cli --help` to discover graph, evaluation, and session commands. Correlation and scoring settings can also be supplied through the [example YAML configuration](config.yaml.example).

## Compare two versions of a detection rule

Open **Compare rule versions** in the local workbench or visit [/rule-comparison](http://127.0.0.1:5000/rule-comparison). The page starts with the PowerShell script-block rule, an editable candidate, and a synthetic development corpus. Run the comparison, expand a changed record, and inspect the retained process-lineage relationship under **Evidence changes**. Switch to the held-out corpus to see whether the improvement generalizes. An exported comparison case can be opened with **Import data** in the investigation workbench.

```bash
python -m aegis.cli rules compare --baseline rules/execution/suspicious_powershell_scriptblock.yml --candidate examples/rule-tuning/candidate.yml --dataset examples/rule-tuning/development.json --output comparison.json
```

The candidate suppresses two exact help-only commands. In development, the false-positive count falls from one to zero. In the held-out set it falls from two to one: a different help query still fires. Both runs retain the labeled positive and its lineage to an independently detected Sysmon event. These small corpora demonstrate the workflow and its limitations. [Example rules and datasets](examples/rule-tuning)

To bring your own corpus, use a JSON object containing `target_rule_id` and a `records` array. Each row has a `label` and an `event` with a unique `source_record_id`. Label expected target-rule matches `positive` and ordinary activity `benign`. Use `ambiguous` for unresolved events and `context` for related activity detected by other rules. All four labels enter correlation. Only positive and benign rows enter the confusion matrix.

The CLI and `POST /api/v1/rules/compare` share one comparison engine. The API takes `rule_id`, `candidate` (YAML text), and `dataset` (a labeled object, `development`, or `held-out`). The JSON report includes decisions keyed by source record ID, both sets of case bundles, and added, removed, or retained evidence with source references. The comparison holds the other bundled rules and correlation settings fixed. It runs in memory and leaves the rule library and saved cases untouched. Version comparison supports the local evaluator's Windows field selections, literal alternatives, contains/startswith/endswith modifiers, and named boolean conditions.

## Connect another system

**Bring detections in.** A file adapter can emit a versioned envelope such as the following. Use an offset-aware timestamp and a hostname or stable asset ID. Keep the source and environment names consistent across retries.

```json
{
  "schema_version": 1,
  "records": [{
    "timestamp": "2026-10-28T15:04:17Z",
    "hostname": "LAB-WS01",
    "source_record_id": "endpoint-01/182",
    "rule_id": "process-review",
    "rule_name": "Process selected for review",
    "severity": "medium"
  }]
}
```

**Read from a SIEM.** The search connector reads an append-only index using an ingestion timestamp and a unique sortable tie-breaker. The defaults are `event.ingested` and `event.id`. Supply a read-only credential through `AEGIS_SEARCH_API_KEY` or `AEGIS_SEARCH_BEARER_TOKEN`. A successful import with zero rejected records advances the checkpoint.

```bash
python -m aegis.cli search-import --endpoint https://siem.example.org --index alerts-read --checkpoint reports/search.sqlite3 --environment lab
```

**Send cases out.** Submit records to `POST /api/v1/replays`, use the returned case ID with `GET /api/v1/cases/<id>`, and fetch `/export` or `/export?redact=1` under the same case URL. A ticketing integration can retain the case ID and attach the appropriate export. The API also exposes saved-run details, notes, and audit history. [API and connector reference](docs/integrations.md)

## Evaluation and current limits

The labeled benchmark contains eight synthetic alerts from three adjudicated cases with five expected evidence links. It includes overlapping administrative activity so that merging everything inside one time window has a measurable cost.

AEGIS also replayed six OTRF Windows recordings. Retaining Sysmon process creations recovered the four-alert Empire case and reduced false split pairs from ten to zero across 88 reviewed pairs. All 41 reviewed cross-episode pairs stayed separate. Open **Metrics** in the local app for the results by capture. [Results, reproduction commands and timed triage protocol](docs/recorded-evaluation.md)

To inspect a small example, open **Import data**, choose raw Windows events, and import the three-event file below. Open the resulting two-alert case and choose **Evidence map → Inspect process tree**. The parent-to-child edge cites the original creation record, `example-40`. [Synthetic process tree example](examples/replay/process-tree.json)

| Method | Cases produced | Incorrectly merged alert pairs | Incorrectly split alert pairs | Link precision | Link recall |
|---|---:|---:|---:|---:|---:|
| AEGIS | 4 | 0 | 3 | 100% | 80% |
| Time-only baseline | 1 | 20 | 0 | 17.9% | 100% |

AEGIS kept unrelated activity separate on this fixture and missed one expected link. The small labeled corpus measures a specific regression scenario. Broader claims about field accuracy or analyst time savings require additional datasets and timed investigations. Local search imports correlate across batches. SQLite replay processes disjoint batches independently and rebuilds the retained scope when identities overlap. [Methodology](docs/methodology.md) · [Ground truth](tests/fixtures/benchmark/v1/truth.json)

```bash
python -m aegis.eval.benchmark --format markdown
python -m aegis.eval.benchmark --dense 2000
```

The dense-session run reports candidate comparisons, runtime, and peak allocated memory. It exercises the clustering stage under repeated activity on a shared entity.

## Develop and verify

| Location | Responsibility |
|---|---|
| [ingest](aegis/ingest) and [pipelines](aegis/pipelines) | Multi-source telemetry adapters (Windows, Auditd, Zeek, Suricata), search connectors, and Sigma compilation |
| [correlate](aegis/correlate) and [cases.py](aegis/cases.py) | Identity, causal/associative evidence, clustering, explainable risk scoring, and portable snapshots |
| [workbench.py](aegis/workbench.py), [platform.py](aegis/platform.py), and [web](aegis/web) | Transactional case storage, RBAC, workflows, PDF/HTML reporting, and unified SecOps console |
| [Site assets](sites/aegis-workbench/dist) | Browser investigation workbench, synthetic examples, and browser replay worker |
| [tests](tests) and [eval](aegis/eval) | Rule fixtures, correlation experimentation lab, triage simulator, and reproducible benchmarks |
| [Docker deployment](docker-compose.yml) and [PostgreSQL DDL](deploy/postgres_schema.sql) | Containerized multi-service deployment and production PostgreSQL schema |

```bash
python -m pytest
python -m ruff check aegis tests
python -m mypy aegis
python scripts/build_browser_engine.py --check
```

After editing code shared with the browser, run `python scripts/build_browser_engine.py` to refresh the packaged engine. CI checks that its contents match the Python sources. For a new detection, include positive and negative fixtures. For a correlation change, compare the labeled benchmark before and after the change.

## Pilot and field evaluation

Run `python -m aegis.cli pilot` to import a small labeled investigation through the cursor reader, reopen the case database, repeat an unacknowledged batch and verify the resulting case. It defaults to an offline fixture. Supply a dedicated HTTPS search index and your own original export and labels to exercise a live lab. Network and cloud inventories can annotate case entities, and a ticket adapter consumes the immutable revision feed. [Pilot and adapter commands](docs/pilot.md)

Use `python -m aegis.cli measure-rules` for fixture results or pass a reviewed field corpus. The trial recorder captures elapsed time and answer accuracy from actual analyst submissions. [Field measurement commands](docs/pilot.md#field-measurements)

## Security Operations & Research Platform Console

Launch `python -m aegis.cli web` and open [the Operations Console overview](http://127.0.0.1:5000/dashboard) or run the stack with Docker Compose (`docker compose up --build`):

- **Investigations (`/investigations/queue`, `/investigations/alerts`, `/incidents`, `/investigations/reports`)**: Case assignment & resolution workflows, multi-facet alert search, interactive Cytoscape attack graph with root-cause causal path tracing & timeline playback, explainable risk score breakdowns, and downloadable PDF & HTML case reports.
- **Detection Engineering (`/rules`, `/rule-comparison`, `/detection/coverage`, `/detection/health`)**: Author, validate, version, and replay Sigma rules historically, compare rule versions before rollout, inspect the MITRE ATT&CK coverage heatmap, and monitor rule fixture/telemetry channel health alongside analyst false-positive feedback.
- **Research Laboratory (`/research/datasets`, `/research/experiments`, `/metrics`, `/research/simulator`)**: Benchmark 5 correlation strategies (`time_based`, `entity_based`, `process_lineage`, `graph_based`, `combined_aegis`) on precision, recall, false merges/splits, runtime, and `tracemalloc` peak memory, and measure analyst accuracy and Time-to-Triage speedup inside the interactive Triage Simulator.
- **Response, Integrations & Administration (`/playbooks`, `/response/history`, `/integrations/*`, `/admin/*`)**: Safe dry-run/approved containment playbooks, Windows/Linux Auditd/Zeek/Suricata normalization adapters, threat-intel IOC enrichment, Jira/ServiceNow/VANTAGE/REVENANT v1 payload adapters, RBAC roles, workspaces, PostgreSQL schema readiness, retention pruning, and JSON backups.

## License

AEGIS is distributed under the [MIT License](LICENSE).
