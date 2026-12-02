# Windows pilot and integrations

## Verify a labeled investigation

```powershell
python -m aegis.cli pilot
```

The offline pilot uses the three-event process-tree example and the production search pagination, checkpoint, normalization and case persistence code. Its fixture supplies pages in memory. Each batch opens a fresh reader and database connection. After a case is saved, the runner repeats the read and replay before acknowledging the cursor and compares the saved snapshots and revision numbers. At completion it verifies source documents, rule IDs, case membership and supporting source record references. The report names the isolated directory containing the case and checkpoint databases. [Reference events](../examples/replay/process-tree.json) · [Expected investigation](../examples/evaluation/pilot-labels.json)

For a live pilot, use a dedicated, append-only lab index containing the captured records. Provide an independent JSON or NDJSON export of its documents. Put the exact Elasticsearch or OpenSearch document `_id` in each exported row's `source_record_id`, retaining all other source fields. In the labels file, set `index` to the concrete index name. For each expected case, list its `[document ID, Sigma rule ID]` pairs and the document IDs of the expected supporting process creations. Include non-firing events in the original export. An extra document, missing document or unexpected case fails verification. Configure the ingestion time and unique tie-breaker as described in the connector contract. [Search connector requirements](integrations.md#read-only-elasticsearch-and-opensearch-imports)

```powershell
python -m aegis.cli pilot --endpoint https://search.example.org --records lab-events.json --labels lab-labels.json --ca-file lab-ca.pem --batch-size 25
```

The endpoint receives read-only searches. Credentials come from `AEGIS_SEARCH_API_KEY` or `AEGIS_SEARCH_BEARER_TOKEN`. Use `--state-dir` to name an empty destination. The normal `search-import` command remains the continuous ingestion entry point for an evolving index.

## Enrich cases and synchronize tickets

The following local exercise uses the investigation produced by the pilot.

```powershell
$pilotRun = python -m aegis.cli pilot | ConvertFrom-Json
$env:AEGIS_DB = Join-Path $pilotRun.state_directory 'cases.sqlite3'
python -m aegis.cli inventory-import examples/evaluation/pilot-inventory.json
python -m aegis.cli tickets-sync --destination (Join-Path $pilotRun.state_directory 'tickets.sqlite3')
```

Inventory rows use exact entity IDs from case graphs. Use host, user or IP nodes and supply the inventory source, offset-qualified observation time and string attributes such as network zone, cloud identity or account owner. The importer reports unmatched IDs and updates every current matching case. Each new attribute produces an evidence revision. Repeating the same input is idempotent. [Example inventory](../examples/evaluation/pilot-inventory.json)

The ticket mirror stores one current ticket per investigation and source database. Each delivery contains a stable ticket ID, revision, sequence, change kind, merge destination if applicable, and redacted summary. A second sync picks up only later revisions. Use `--limit` to bound work. For an external case-management integration, supply `--webhook https://receiver.example.org/cases` and optionally set `AEGIS_TICKET_TOKEN`. The receiver should acknowledge a committed event with HTTP 2xx and deduplicate by `Idempotency-Key`. Delivery resumes from the last acknowledgement on the next invocation. Back up the ticket mirror to preserve its cursors. The full case bundle, notes and inventory values stay in AEGIS.

## Incremental ingestion benchmark

```sh
python -m aegis.eval.incremental --hosts 500 --alerts-per-host 20 --hosts-per-batch 10
```

In the verified run, 50 batches contained 10,000 synthetic alerts from 500 independent hosts. The first batch initialized the index and 49 used the disjoint-batch path. The correlator examined 10,000 alert inputs. Rebuilding on every batch would examine 255,000. All 500 case evidence snapshots matched a one-shot replay after excluding database-assigned IDs and revision counters. The command also reports measured elapsed time on the local machine. Workloads with shared entities or late context exercise the scope-rebuild path.

## Field measurements

```sh
python -m aegis.cli measure-rules
python -m aegis.cli measure-rules --corpus reviewed-events.json
```

The default run uses 13 positive and 13 negative synthetic rule fixtures. For a field measurement, supply an array of objects containing an `event` with a unique `source_record_id` and a `labels` map from rule ID to `positive` or `negative`. Review the expected behavior independently, including ordinary records that fired no alert. Each labeled event/rule pair contributes once to the confusion matrix. The output includes per-rule and pooled counts, recall, false-positive rate and unreviewed firings. A missing denominator produces JSON null.

For analyst timing, prepare a private answer key for each assigned variant, for example `{"root_process":"job.exe","affected_hosts":["LAB-01"]}`. Use a pseudonymous participant ID, alternate variant and method order, and follow the published exercise protocol. At evidence release the recorder starts the clock. It records elapsed time when the analyst submits the initiating process and again when they submit the affected hosts. Matching is case-insensitive, host order is immaterial, and each correct answer contributes half a point.

```sh
python -m aegis.cli triage-trial --database reports/trials.db --participant P01 --scenario pair1 --method manual_query --answer-key variant-a-key.json
python -m aegis.cli triage-trial --database reports/trials.db --participant P01 --scenario pair1 --method aegis_graph --answer-key variant-b-key.json
python -m aegis.cli triage-summary reports/trials.db
```

The summary reports complete pairs and unpaired observations separately. Only complete pairs contribute to mean times, accuracy and measured speedup. Field accuracy requires a representative labeled corpus, and analyst time savings require real participants. [Exercise protocol](recorded-evaluation.md#run-a-timed-triage-exercise)
