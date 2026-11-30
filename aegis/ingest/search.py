"""Read-only, cursor-based import from append-only Elasticsearch/OpenSearch indices."""

from __future__ import annotations

import json
import re
import sqlite3
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


class _RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Cursor:
    stream: str
    previous: list[Any] | None
    last: list[Any] | None


class SearchSource:
    """Read one bounded batch, then acknowledge it only after replay succeeds."""

    def __init__(self, endpoint: str, index: str, *, time_field: str = "event.ingested",
                 id_field: str = "event.id", page_size: int = 500, api_key: str | None = None,
                 bearer_token: str | None = None, ca_file: str | None = None):
        url = urlsplit(endpoint)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("A search endpoint must be an HTTPS URL without embedded credentials, query, or fragment")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._*,-]*", index):
            raise ValueError("Invalid index or index pattern")
        for field in (time_field, id_field):
            if not re.fullmatch(r"[@a-zA-Z0-9_][a-zA-Z0-9_.-]*", field):
                raise ValueError("Invalid search sort field")
        if time_field == id_field or not 1 <= page_size <= 1000:
            raise ValueError("Specify distinct sort fields and a page size between 1 and 1000")
        if api_key and bearer_token:
            raise ValueError("Choose one authentication method")
        endpoint = endpoint.rstrip("/")
        self.url = f"{endpoint}/{quote(index, safe='*,-._')}/_search"
        self.source = f"{endpoint}/{index}"
        self.stream = json.dumps([self.source, time_field, id_field])
        self.sort = [{time_field: "asc"}, {id_field: "asc"}]
        self.page_size = page_size
        self.headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if api_key:
            self.headers["Authorization"] = f"ApiKey {api_key}"
        elif bearer_token:
            self.headers["Authorization"] = f"Bearer {bearer_token}"
        self.opener = build_opener(_RefuseRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))

    def _search(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        request = Request(self.url, json.dumps(body).encode(), self.headers, method="POST")
        for attempt in range(3):
            try:
                with self.opener.open(request, timeout=20) as response:
                    content = response.read(32 * 1024 * 1024 + 1)
                if len(content) > 32 * 1024 * 1024:
                    raise ValueError("Search page exceeds 32 MiB. Reduce page size")
                data = json.loads(content)
                if data.get("timed_out") or data.get("_shards", {}).get("failed"):
                    raise ValueError("Search returned a partial page")
                hits = data["hits"]["hits"]
                if not isinstance(hits, list):
                    raise ValueError("Malformed search response")
                return hits
            except HTTPError as exc:
                exc.close()
                if exc.code not in {429, 502, 503, 504} or attempt == 2:
                    raise ValueError(f"Search request failed with HTTP {exc.code}") from exc
            except (URLError, TimeoutError) as exc:
                if attempt == 2:
                    raise ValueError("Search connection failed. Check the endpoint, CA and connectivity") from exc
            time.sleep(0.25 * (2 ** attempt))
        raise RuntimeError("Search retries exhausted")

    @staticmethod
    def _position(connection: sqlite3.Connection, stream: str) -> list[Any] | None:
        row = connection.execute("SELECT position FROM search_cursor WHERE stream=?", (stream,)).fetchone()
        return json.loads(row[0]) if row else None

    def read(self, checkpoint_path: Path | str, *, limit: int = 10000) -> tuple[list[dict[str, Any]], Cursor]:
        if not 1 <= limit <= 100000:
            raise ValueError("Import limit must be between 1 and 100000")
        path = Path(checkpoint_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.execute("CREATE TABLE IF NOT EXISTS search_cursor(stream TEXT PRIMARY KEY, position TEXT NOT NULL)")
            previous = self._position(connection, self.stream)
        finally:
            connection.close()
        last = previous
        records: list[dict[str, Any]] = []
        while len(records) < limit:
            size = min(self.page_size, limit - len(records))
            query: dict[str, Any] = {"size": size, "sort": self.sort, "track_total_hits": False}
            if last is not None:
                query["search_after"] = last
            hits = self._search(query)
            if len(hits) > size:
                raise ValueError("Search returned too many hits")
            for hit in hits:
                sort = hit.get("sort")
                if not isinstance(sort, list) or len(sort) != 2 or any(type(v) not in {str, int, float} for v in sort):
                    raise ValueError("Every search hit requires an ingestion time and a unique sortable ID")
                if last is not None and sort <= last:
                    raise ValueError("Search sort keys must increase. Check the unique tie-breaker mapping")
                if not isinstance(hit.get("_source"), dict) or not hit.get("_index") or not hit.get("_id"):
                    raise ValueError("Search hit lacks its source, index, or document identifier")
                ref = json.dumps([hit["_index"], hit["_id"]], separators=(",", ":"))
                records.append({**hit["_source"], "source_record_id": ref})
                last = sort
            if len(hits) < size:
                break
        return records, Cursor(self.stream, previous, last)

    def commit(self, checkpoint_path: Path | str, cursor: Cursor) -> None:
        if cursor.stream != self.stream:
            raise ValueError("Cursor belongs to a different search stream")
        if cursor.previous == cursor.last:
            return
        connection = sqlite3.connect(checkpoint_path)
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                current = self._position(connection, self.stream)
                if current == cursor.last:
                    return
                if current != cursor.previous:
                    raise ValueError("The import cursor changed concurrently. Replay from the current checkpoint")
                connection.execute("INSERT OR REPLACE INTO search_cursor VALUES (?, ?)",
                                   (self.stream, json.dumps(cursor.last)))
        finally:
            connection.close()
