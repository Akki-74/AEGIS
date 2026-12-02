# Replay and search imports

AEGIS uses the same normalizer for files, the workbench API and search imports. A replay names its source and environment. Reuse those names across retries and choose a distinct environment for each organization or lab.

## File contract

JSON files accept a record array or the versioned envelope below. A JSONL or NDJSON file contains one record per nonempty line. Invalid JSON names its line and stops file loading. A valid batch can contain independently rejected records. Each rejection reports its one-based position and reason.

```json
{
  "schema_version": 1,
  "records": [
    {
      "source_record_id": "sensor-3/event-182",
      "timestamp": "2026-10-28T15:04:17Z",
      "hostname": "LAB-WS01",
      "asset_id": "lab-asset-01",
      "boot_id": "boot-24",
      "username": "LAB\\analyst",
      "rule_id": "endpoint-process-review",
      "rule_version": "2",
      "rule_name": "Process selected for review",
      "severity": "medium",
      "process_guid": "proc-15",
      "parent_process_guid": "proc-12",
      "raw_event": {"EventID": 1}
    }
  ]
}
```

In `alerts` mode each record represents a detection. Provide a timestamp with a UTC offset and a host name or asset ID. Supply stable source identifiers and rule IDs when available. An unclassified legacy record receives the rule identifier `unclassified`. The normalizer keeps source event time in UTC and stores the source record reference, environment and rule version in `extra`. Missing record IDs fall back to a content digest. Each canonical alert ID incorporates the environment, source, source record reference and rule ID. Replaying under a different source name gives the record a new identity. Duplicate identical inputs within a batch collapse to one detection. Conflicting records that use one detection identity produce a rejection.

In `events` mode the local evaluator runs the repository's bundled Windows rules against each event. It accepts flat Windows fields and common ECS/Winlogbeat fields, including `winlog.event_data`. Each matching rule produces an alert with the rule file's SHA-256 digest. Valid events that match zero rules contribute zero alerts. The original payload remains attached to each detection. Use `alerts` mode for detections already evaluated by a SIEM or EDR.

The resolver scopes entities to their environment. For process and logon identifiers it uses the supplied stable asset and boot identifiers when available. Entity metadata records hostname and boot fallbacks, so an analyst can inspect the identity assumptions. IP associations remain contextual evidence.

### Process creation evidence

In `events` mode, send Sysmon Event ID 1 on the `Microsoft-Windows-Sysmon/Operational` channel with an offset-qualified timestamp, endpoint identity, `ProcessGuid`, `ParentProcessGuid`, `Image` and `ParentImage`. Both GUIDs must identify distinct, nonzero process instances. Winlogbeat event data and ECS process and parent entity IDs are also supported. Supply `source_record_id` for traceability and `boot_id` and `asset_id` when the collector has them. The workbench retains the creation time, scope, parent and child instances and image paths, source and source record ID.

The graph shows up to four observed ancestor hops. To support grouping, the immediate parent must also act in another alert and both alerts must occur within 30 seconds of the observed birth. Child activity can precede the creation timestamp by up to one second to accommodate event ordering. Shared system parents, parents with unknown image names, and parents known to predate the child by more than the correlation window supply context only. Conflicting birth identities are excluded. The graph records the supporting creation and the IDs of the alerts involved.

SQLite replay retains creations across imports in the same investigation scope. They can arrive before or after the alerts and can update a case revision. Repeating an identical observation is idempotent. Reusing a source record ID with different creation data rolls back the import. The standalone browser evaluates the evidence present in each imported batch. Replay the original events to populate context for historical non-firing records discarded by earlier releases. [Three-event example](../examples/replay/process-tree.json)

## Read-only Elasticsearch and OpenSearch imports


Use an append-only source with a sortable ingestion timestamp and a globally unique keyword tie-breaker with doc values. The default fields are `event.ingested` and `event.id`. Map and populate both fields before importing. The checkpoint follows ingestion order so delayed source event times can retain their historical timestamps. Documents inserted behind the committed sort position require a fresh replay with a separate checkpoint. Mutable indices require a snapshot or export for reproducible results. [Elasticsearch pagination](https://www.elastic.co/docs/reference/elasticsearch/rest-apis/paginate-search-results) · [OpenSearch pagination](https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/)

```powershell
aegis search-import --endpoint https://siem.example.org --index alerts-read --checkpoint reports/lab-search.sqlite3 --environment lab --input-kind alerts
```

Configure a read-only credential in `AEGIS_SEARCH_API_KEY` or `AEGIS_SEARCH_BEARER_TOKEN`. HTTPS certificate validation is enabled. Use `--ca-file` for a private certificate authority. The connector sends searches to the configured index, refuses redirects, and retries transient connection errors, rate limits and temporary service failures. Use `--page-size` to control response size and `--limit` to cap records per replay. Each invocation reconciles its alerts with retained evidence in the same environment and correlation/scoring policy.

Use a dedicated checkpoint per destination database, environment and input mode. The connector saves its last sort position only after the replay succeeds with zero rejected records. A partially rejected replay retains the accepted cases and reports records to correct. Re-running an interrupted import reads again from the previous checkpoint. Concurrent acknowledgements cannot move a cursor backwards. Preserve the checkpoint alongside the case database when backing up a deployment.

## Investigation API

Use the same authenticated origin as the workbench. The default workstation configuration accepts loopback clients. The API accepts JSON requests up to 8 MiB and at most 10,000 source records in one replay.

| Method and route | Result |
|---|---|
| `POST /api/v1/replays` | Submit `schema_version: 1` and a `records` array. Optional fields include `environment`, `source`, `input_kind`, `window_minutes`, and `gap_minutes`. The response contains a run ID, incident snapshots, and row-level rejections. |
| `GET /api/v1/replays/<run_id>` | Recover the settings, rejection details, actor, and case IDs for a saved run. |
| `GET /api/v1/cases` | List saved incidents ranked by score. |
| `GET /api/v1/cases/<id>` | Read a versioned case bundle with an incident, evidence graph, timeline, and notes. |
| `POST /api/v1/cases/<id>/notes` | Append a note using a JSON object with a `message` field. The server supplies the actor and timestamp. |
| `GET /api/v1/cases/<id>/export` | Download the portable bundle. Add `?redact=1` to export a summary of severity, score, counts, and recognized technique IDs. |
| `GET /api/v1/audit` | Read the 500 most recent replay, note, plan preview, and export actions. |

A full bundle can be opened in the private Site through **Import data**. A ticketing or case-management adapter can store the case ID and consume either export. A local investigation has a durable ID and a numbered sequence of immutable evidence snapshots. An identical replay creates a new run and refers back to the same cases and analyst notes. Configure the same `AEGIS_DB` path when invoking CLI and web processes from different directories.

## Local investigation revisions

Files, API replays, and the search connector share one SQLite transaction for case changes, replay membership, revision snapshots, and feed entries. Use distinct environment names for unrelated laboratories or investigations that must stay separate. Source names distinguish alert origins within an environment, allowing an investigation to link evidence from different sources. Correlation and scoring settings partition the replay history. Choosing another policy starts a separate set of investigations.

The local engine indexes resolved entities, process host identities and alert IDs per scope. A batch with entirely new keys can be correlated on its own. Overlapping keys, including creations on previously indexed hosts, and the first replay of a pre-index database trigger a full scope rebuild. Late records remain eligible across restarts. The replay response reports the strategy and alert count passed to correlation. An incoming record that conflicts with a stored alert ID fails the transaction. An identical retry records a run and emits zero evidence changes. [Pilot and scale benchmark](pilot.md)

When evidence joins two investigations, the oldest assigned investigation receives the combined case and notes. The other URLs resolve to the surviving case. Historical exports still use their original IDs and revision numbers. If evidence splits a case, its largest overlapping component keeps its ID and notes. Snapshots in a historical export contain the notes recorded at revision creation. A current export includes subsequent notes. Analyst note additions appear in the audit log.

| Operation | Contract |
|---|---|
| `GET /api/v1/cases/<id>/revisions?after=0` | Ordered revision events for one case, up to 100 per request. |
| `GET /api/v1/cases/<id>/export?revision=1` | Portable bundle frozen at revision 1. Add `&redact=1` for a summary. |
| `GET /api/v1/changes?after=0` | Versioned local change feed. Use the returned `next_cursor` on the next request. |
| `POST /api/v1/cases/<id>/context` | Attach an observation to a graph node. Reposting the same observation is idempotent. |
| `GET /api/v1/replays/<run_id>` | Includes `case_revisions` mapping returned case IDs to their revisions during that run. |

An inventory adapter can post the following JSON, replacing the example node ID with an actual `graph.nodes[].data.id` from the case. Context is a sourced annotation. It does not change the evidence-derived score. Different observations are retained with their observation times. The local **Revisions** tab displays their provenance.

```json
{"entity_id":"host:lab01","attribute":"asset_owner","value":"Infrastructure","source":"inventory.csv","observed_at":"2026-12-01T08:00:00Z"}
```

### Consume changes without an external system

```bash
python -m aegis.cli changes --after 0 > case-changes.jsonl
```

Each line contains a database-local `sequence`, `case_id`, `revision`, change kind, and delta. The delta identifies added or removed alert IDs and added, removed, or changed relationships. Context events include the observation. Merge events identify the surviving case. Consumers can fetch the exact evidence using the event's case ID and revision. Persist the highest processed sequence after applying each event and pass it as `--after` on the next run. A consumer retrying a delivery can deduplicate by case ID and revision within that database.

The browser-only Site supports portable case bundles and isolated replay. Continuous reconciliation, enrichment writes, and the cursor feed run in the local SQLite service.
