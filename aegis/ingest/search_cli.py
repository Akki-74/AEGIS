"""CLI entry point for read-only search imports."""

import json
import os
import sqlite3
from pathlib import Path

import click

from aegis.ingest.search import SearchSource


@click.command("search-import")
@click.option("--endpoint", required=True, help="HTTPS Elasticsearch or OpenSearch endpoint.")
@click.option("--index", required=True, help="Append-only index or index pattern.")
@click.option("--checkpoint", required=True, type=click.Path(path_type=Path, dir_okay=False))
@click.option("--environment", default="default", show_default=True)
@click.option("--input-kind", type=click.Choice(["events", "alerts"]), default="alerts", show_default=True)
@click.option("--time-field", default="event.ingested", show_default=True)
@click.option("--id-field", default="event.id", show_default=True)
@click.option("--page-size", default=500, type=click.IntRange(1, 1000))
@click.option("--limit", default=10000, type=click.IntRange(1, 100000))
@click.option("--ca-file", type=click.Path(exists=True, dir_okay=False))
def search_import(endpoint, index, checkpoint, environment, input_kind, time_field, id_field, page_size, limit, ca_file):
    """Import a batch and checkpoint only after all records pass replay validation."""
    from aegis.workbench import CaseStore

    try:
        adapter = SearchSource(endpoint, index, time_field=time_field, id_field=id_field, page_size=page_size,
                               api_key=os.environ.get("AEGIS_SEARCH_API_KEY"),
                               bearer_token=os.environ.get("AEGIS_SEARCH_BEARER_TOKEN"), ca_file=ca_file)
        records, cursor = adapter.read(checkpoint, limit=limit)
        if not records:
            click.echo("No new records.")
            return
        result = CaseStore().replay(records, source=adapter.source, environment=environment,
                                    input_kind=input_kind, actor="cli")
        rejected = result["rejected"]
        click.echo(json.dumps({"records": len(records), "run_id": result["run_id"],
                               "incidents": len(result["incidents"]), "rejected": rejected}))
        if rejected:
            raise click.ClickException("Correct the rejected records and retry from the same checkpoint.")
        adapter.commit(checkpoint, cursor)
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
