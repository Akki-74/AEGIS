"""Workbench endpoints and access policy shared by the new and classic consoles."""
from __future__ import annotations

import ipaddress
import json
import os
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash

from aegis.cases import redacted_summary
from aegis.ingest.replay import read_records
from aegis.workbench import CaseStore


def loopback(value: str | None) -> bool:
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value or "").is_loopback
    except ValueError:
        return False


def register_workbench(app: Flask, root: Path, store: CaseStore) -> None:
    assets = root / "sites" / "aegis-workbench" / "dist"
    users_file = app.config.get("AEGIS_USERS_FILE") or os.environ.get("AEGIS_USERS_FILE")
    users = json.loads(Path(users_file).read_text("utf8")) if users_file else None
    if users_file and (not isinstance(users, dict) or not users or not all(isinstance(h, str) for h in users.values())):
        raise ValueError("AEGIS_USERS_FILE must contain usernames mapped to password hashes")

    @app.before_request
    def authorize():
        if users is not None:
            auth = request.authorization
            if not auth or auth.type != "basic" or not check_password_hash(
                    users.get(auth.username, ""), auth.password or ""):
                return Response("Analyst sign-in required", 401, {"WWW-Authenticate": 'Basic realm="AEGIS", charset="UTF-8"'})
            g.actor = auth.username
        else:
            if not loopback(request.remote_addr) or not loopback(urlsplit(request.host_url).hostname):
                return jsonify(error="Configure analyst accounts for shared access."), 403
            g.actor = "local-analyst"
        if request.method == "POST":
            if request.endpoint == "api_test_rule" and not request.content_length:
                return None
            if not request.is_json:
                return jsonify(error="Send an application/json object."), 415
            origin = request.headers.get("Origin")
            if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
                return jsonify(error="Cross-origin changes are disabled."), 403
            if not isinstance(request.get_json(silent=True), dict):
                return jsonify(error="Expected a JSON object."), 400

    @app.after_request
    def private_response(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/workbench/")
    @app.get("/workbench/<path:filename>")
    def workbench(filename="index.html"):
        return send_from_directory(assets, filename)

    @app.get("/api/v1/cases")
    def cases_list():
        return jsonify(incidents=[{k: v for k, v in case.items() if k not in
                                   {"alerts", "entities", "evidence_graph"}} for case in store.incidents()])

    @app.post("/api/v1/replays")
    @app.post("/api/correlate")
    def api_correlate():
        data = request.get_json()
        config = app.config["AEGIS_CONFIG"]
        presets = {
            "full_attack_chain": ["malicious/full_attack_chain.json"],
            "admin_powershell": ["benign/admin_powershell_session.json"],
            "mixed": ["malicious/full_attack_chain.json", "benign/admin_powershell_session.json"],
            "otrf_sample": ["public_datasets/otrf_attack_sample.json"],
            "benchmark": ["benchmark/v1/alerts.json"],
        }
        records = data.get("alerts", data.get("records"))
        preset = data.get("dataset_preset")
        try:
            if records is None and isinstance(preset, str) and preset in presets:
                records = [row for p in presets[preset] for row in read_records(root / "tests" / "fixtures" / p)]
            if not isinstance(records, list) or not records or len(records) > 10000:
                raise ValueError("Supply 1 to 10000 records or choose an available sample.")
            if type(data.get("schema_version", 1)) is not int or data.get("schema_version", 1) != 1:
                raise ValueError("Unsupported replay schema version")
            window = data.get("window_minutes", config.correlation.window_minutes)
            gap = data.get("gap_minutes", config.correlation.gap_timeout_minutes)
            if any(type(v) is not int or not 1 <= v <= 10080 for v in (window, gap)):
                raise ValueError("Window and gap must be whole minutes between 1 and 10080.")
            config = replace(config, correlation=replace(config.correlation, window_minutes=window, gap_timeout_minutes=gap))
            start = time.monotonic()
            result = store.replay(records, source=data.get("source", "file"), environment=data.get("environment", "default"),
                                  input_kind=data.get("input_kind", "alerts"), config=config, actor=g.actor)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        count = len(result["incidents"])
        pstore = app.config.get("PLATFORM_STORE")
        if pstore is not None:
            for inc in result["incidents"]:
                sev = str(inc.get("severity", "info")).lower()
                if sev in ("critical", "high"):
                    pstore.add_notification(
                        kind="critical_incident",
                        severity=sev,
                        title=f"{sev.upper()} incident correlated ({inc['incident_id'][:10]})",
                        message=f"{inc.get('alert_count', 0)} alerts across {', '.join(inc.get('hosts', [])) or 'unknown hosts'}",
                        resource_id=inc["incident_id"],
                        actor=g.actor,
                    )
        return jsonify(**result, status="success", duration_s=round(time.monotonic() - start, 4),
                       raw_alert_count=len(records), incident_count=count,
                       noise_reduction_pct=round(100 * (1 - count / len(records)), 1),
                       compression_ratio=f"{len(records) / count:.1f}:1" if count else "N/A")

    @app.get("/api/v1/cases/<cid>")
    def case_detail(cid):
        bundle = store.bundle(cid)
        return jsonify(bundle) if bundle else (jsonify(error="Unknown case"), 404)

    @app.get("/api/v1/cases/<cid>/export")
    def case_export(cid):
        version = request.args.get("revision")
        if version is not None and (not version.isascii() or not version.isdecimal() or len(version)>9 or int(version)<1):
            return jsonify(error="Invalid revision"), 400
        bundle = store.bundle(cid, int(version) if version else None)
        if not bundle:
            return jsonify(error="Unknown case"), 404
        redact = request.args.get("redact") == "1"
        store.record(g.actor, "export_summary" if redact else "export", cid)
        response = jsonify(redacted_summary(bundle["incident"]) if redact else bundle)
        response.headers["Content-Disposition"] = f'attachment; filename="aegis-{cid}.json"'
        return response

    @app.post("/api/v1/cases/<cid>/notes")
    def case_note(cid):
        message = request.get_json().get("message")
        if not isinstance(message, str) or not 1 <= len(message.strip()) <= 4000:
            return jsonify(error="Enter a note between 1 and 4000 characters."), 400
        note = store.add_note(cid, g.actor, message.strip())
        return (jsonify(note), 201) if note else (jsonify(error="Unknown case"), 404)

    @app.get("/api/v1/replays/<run_id>")
    def replay_details(run_id):
        run = store.run(run_id)
        return jsonify(run) if run else (jsonify(error="Unknown replay"), 404)

    @app.get("/api/v1/changes")
    @app.get("/api/v1/cases/<cid>/revisions")
    def changes(cid=None):
        cursor = request.args.get("after", "0")
        if not cursor.isascii() or not cursor.isdecimal() or len(cursor)>18:
            return jsonify(error="Invalid cursor"), 400
        events = store.changes(int(cursor), cid)
        return jsonify(events=events, next_cursor=events[-1]["sequence"] if events else int(cursor))

    @app.post("/api/v1/cases/<cid>/context")
    def enrich_case(cid):
        data = request.get_json()
        from aegis.integrations import observation
        try:
            revision = store.enrich(cid, observation(data), g.actor)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(revision=revision) if revision else (jsonify(error="Unknown case"), 404)

    @app.get("/api/v1/audit")
    def audit():
        return jsonify(entries=store.history())

