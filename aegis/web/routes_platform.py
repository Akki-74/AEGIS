"""Platform routes and REST APIs for SOC workbench, detection studio, research lab, integrations, and admin."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, Response, g, jsonify, render_template, request

from aegis.correlate.scoring import IncidentScorer
from aegis.correlate.schema import Incident
from aegis.eval.experiments import load_experiment_dataset, run_correlation_experiment
from aegis.eval.health import (
    evaluate_rule_diagnostics,
    historical_replay_rule,
    validate_sigma_yaml,
)
from aegis.eval.simulator import (
    grade_simulator_submission,
    launch_simulator_scenario,
    list_simulator_scenarios,
    summarize_simulator_ttt,
)
from aegis.graph.builder import AttackGraphBuilder
from aegis.graph.reports import render_case_html_report, render_case_pdf_report
from aegis.ingest.adapters import (
    deliver_webhook_payload,
    format_outbound_payload,
    match_case_iocs,
    normalize_multi_source,
)
from aegis.ingest.replay import normalize_records, read_records
from aegis.platform import (
    ROLE_PERMISSIONS,
    VALID_ROLES,
    PlatformStore,
)
from aegis.storage.postgres import POSTGRES_DDL, validate_postgres_dsn
from aegis.workbench import CaseStore


def _safe_load_incidents(root: Path, store: CaseStore) -> list[dict[str, Any]]:
    saved = store.incidents()
    incidents_file = root / "reports" / "incidents.json"
    if incidents_file.exists():
        try:
            data = json.loads(incidents_file.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                known = {i["incident_id"] for i in saved}
                return saved + [i for i in data if i.get("incident_id") not in known]
        except Exception:
            pass
    return saved


def _collect_rules(root: Path) -> list[dict[str, Any]]:
    rules_dir = root / "rules"
    rules_list: list[dict[str, Any]] = []
    if not rules_dir.exists():
        return rules_list
    for yml_file in sorted(rules_dir.rglob("*.yml")):
        try:
            data = yaml.safe_load(yml_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            rel_path = yml_file.relative_to(rules_dir).as_posix()
            tags = data.get("tags", [])
            tactics = sorted({
                str(t).lower().replace("attack.", "").replace("_", " ").title()
                for t in tags if str(t).lower().startswith("attack.") and not str(t).lower().startswith("attack.t")
            })
            techniques = sorted({
                str(t).lower().replace("attack.", "").upper()
                for t in tags if str(t).lower().startswith("attack.t")
            })
            rules_list.append({
                "id": str(data.get("id", rel_path)),
                "title": str(data.get("title", yml_file.stem)),
                "rel_path": rel_path,
                "category": rel_path.split("/")[0] if "/" in rel_path else "general",
                "status": str(data.get("status", "experimental")),
                "level": str(data.get("level", "medium")),
                "description": str(data.get("description", "")).strip(),
                "author": str(data.get("author", "AEGIS Detection Engineering")),
                "date": str(data.get("date", "")),
                "tactics": tactics,
                "techniques": techniques,
                "raw_yaml": yml_file.read_text(encoding="utf-8"),
            })
        except Exception:
            continue
    return rules_list


def register_platform(app: Flask, root: Path, store: CaseStore, pstore: PlatformStore) -> None:
    """Register all extended SOC workbench, research lab, integrations, and admin routes."""

    @app.context_processor
    def inject_platform_globals() -> dict[str, Any]:
        try:
            notifications = pstore.list_notifications(limit=15)
            unread = sum(1 for n in notifications if not n.get("is_read"))
            settings = pstore.get_settings()
            workspaces = pstore.list_workspaces()
            actor = getattr(g, "actor", "local-analyst")
            role = pstore.get_role(actor)
        except Exception:
            notifications, unread, settings, workspaces, actor, role = [], 0, {}, [], "local-analyst", "admin"
        return {
            "unread_notifications": unread,
            "recent_notifications": notifications[:8],
            "platform_settings": settings,
            "platform_workspaces": workspaces,
            "current_actor": actor,
            "current_role": role,
        }

    def _check_perm(perm: str) -> Response | tuple[Response, int] | None:
        actor = getattr(g, "actor", "local-analyst")
        if not pstore.has_permission(actor, perm):
            return jsonify(error=f"Role '{pstore.get_role(actor)}' lacks permission '{perm}'."), 403
        return None

    # ── Phase 1: Investigation Workbench Routes & APIs ───────────────────

    @app.get("/investigations/queue")
    def investigations_queue_page():
        incidents = _safe_load_incidents(root, store)
        workflows = pstore.all_workflows()
        status_filter = request.args.get("status", "").strip().lower()
        sev_filter = request.args.get("severity", "").strip().lower()
        ws_filter = request.args.get("workspace", "").strip().lower()
        q = request.args.get("q", "").strip().lower()

        rows: list[dict[str, Any]] = []
        for inc in incidents:
            cid = inc.get("incident_id", "")
            wf = workflows.get(cid, {"status": "open", "assigned_analyst": "", "resolution_reason": "", "workspace": "default"})
            if status_filter and wf["status"] != status_filter:
                continue
            if sev_filter and inc.get("severity", "").lower() != sev_filter:
                continue
            if ws_filter and wf.get("workspace", "default").lower() != ws_filter:
                continue
            blob = " ".join([
                cid,
                str(inc.get("severity", "")),
                " ".join(inc.get("hosts", [])),
                " ".join(inc.get("users", [])),
                " ".join(inc.get("techniques", [])),
                str(wf.get("assigned_analyst", "")),
            ]).lower()
            if q and q not in blob:
                continue
            rows.append({**inc, "workflow": wf})

        return render_template(
            "queue.html",
            active_tab="queue",
            cases=rows,
            total_cases=len(incidents),
            filters={"status": status_filter, "severity": sev_filter, "workspace": ws_filter, "q": q},
            users=pstore.list_users(),
        )

    @app.get("/investigations/alerts")
    def alert_explorer_page():
        incidents = _safe_load_incidents(root, store)
        host_f = request.args.get("host", "").strip().lower()
        user_f = request.args.get("user", "").strip().lower()
        ip_f = request.args.get("ip", "").strip().lower()
        proc_f = request.args.get("process", "").strip().lower()
        tech_f = request.args.get("technique", "").strip().upper()
        sev_f = request.args.get("severity", "").strip().lower()
        start_f = request.args.get("start", "").strip()
        end_f = request.args.get("end", "").strip()

        feedback_list = pstore.list_alert_feedback()
        fb_by_alert = {fb["alert_id"]: fb for fb in feedback_list}

        alerts: list[dict[str, Any]] = []
        for inc in incidents:
            cid = inc.get("incident_id", "")
            for a in inc.get("alerts", []):
                raw = a.get("raw_event") or {}
                proc_blob = " ".join(str(x) for x in (
                    a.get("process_guid", ""), a.get("parent_process_guid", ""),
                    raw.get("Image", ""), raw.get("CommandLine", ""), raw.get("ScriptBlockText", ""),
                ) if x)
                ip_blob = f"{a.get('source_ip', '')} {a.get('dest_ip', '')}".strip()
                ts = str(a.get("timestamp", ""))
                if host_f and host_f not in str(a.get("hostname", "")).lower():
                    continue
                if user_f and user_f not in str(a.get("username", "")).lower():
                    continue
                if ip_f and ip_f not in ip_blob.lower():
                    continue
                if proc_f and proc_f not in proc_blob.lower():
                    continue
                if tech_f and tech_f not in str(a.get("mitre_technique", "")).upper():
                    continue
                if sev_f and sev_f != str(a.get("severity", "")).lower():
                    continue
                if start_f and ts and ts < start_f:
                    continue
                if end_f and ts and ts > end_f:
                    continue
                alerts.append({
                    **a,
                    "case_id": cid,
                    "process_summary": proc_blob[:180],
                    "ip_summary": ip_blob,
                    "feedback": fb_by_alert.get(a.get("alert_id", "")),
                })

        alerts.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
        return render_template(
            "alerts.html",
            active_tab="alerts",
            alerts=alerts[:250],
            total_matches=len(alerts),
            filters={
                "host": host_f, "user": user_f, "ip": ip_f, "process": proc_f,
                "technique": tech_f, "severity": sev_f, "start": start_f, "end": end_f,
            },
        )

    @app.get("/investigations/reports")
    def case_reports_page():
        incidents = _safe_load_incidents(root, store)
        workflows = pstore.all_workflows()
        return render_template(
            "reports.html",
            active_tab="reports",
            cases=[{**inc, "workflow": workflows.get(inc.get("incident_id", ""), pstore.get_workflow(inc.get("incident_id", "")))} for inc in incidents],
        )

    @app.post("/api/v1/cases/<cid>/status")
    def api_update_case_status(cid: str):
        denied = _check_perm("investigate")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            wf = pstore.update_workflow(
                cid,
                status=data.get("status"),
                assigned_analyst=data.get("assigned_analyst"),
                resolution_reason=data.get("resolution_reason"),
                workspace=data.get("workspace"),
                actor=g.actor,
            )
            store.record(g.actor, f"case_status:{wf['status']}", cid)
            return jsonify(status="success", workflow=wf)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.get("/api/v1/cases/<cid>/report")
    def api_case_report(cid: str):
        fmt = request.args.get("format", "html").strip().lower()
        bundle = store.bundle(cid)
        if bundle is None:
            inc_dict = next((i for i in _safe_load_incidents(root, store) if i.get("incident_id") == cid), None)
            if not inc_dict:
                return jsonify(error="Case not found"), 404
            inc_obj = Incident.from_dict(inc_dict)
            builder = AttackGraphBuilder()
            bundle = {
                "schema_version": 1,
                "incident": inc_dict,
                "notes": [],
                "graph": builder.build(inc_obj),
                "timeline": builder.build_timeline(inc_obj),
            }
        workflow = pstore.get_workflow(cid)
        explanation = IncidentScorer().explain(Incident.from_dict(bundle["incident"]))
        pb_hist = [r for r in pstore.list_response_history(50) if r.get("incident_id") == cid]
        if fmt == "pdf":
            pdf_bytes = render_case_pdf_report(bundle, workflow=workflow, score_explanation=explanation)
            resp = Response(pdf_bytes, mimetype="application/pdf")
            resp.headers["Content-Disposition"] = f'attachment; filename="aegis-case-{cid[:12]}.pdf"'
            return resp
        html = render_case_html_report(bundle, workflow=workflow, score_explanation=explanation, response_history=pb_hist)
        if request.args.get("download") == "1":
            resp = Response(html, mimetype="text/html")
            resp.headers["Content-Disposition"] = f'attachment; filename="aegis-case-{cid[:12]}.html"'
            return resp
        return Response(html, mimetype="text/html")

    @app.post("/api/v1/alerts/<alert_id>/feedback")
    def api_alert_feedback(alert_id: str):
        denied = _check_perm("triage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            entry = pstore.add_alert_feedback(
                alert_id=alert_id,
                case_id=str(data.get("case_id", "")),
                rule_id=str(data.get("rule_id", "unknown")),
                classification=str(data.get("classification", "")),
                analyst=g.actor,
                comment=str(data.get("comment", "")),
                tuning_decision=str(data.get("tuning_decision", "")),
            )
            store.record(g.actor, f"alert_feedback:{entry['classification']}", alert_id)
            return jsonify(status="success", feedback=entry), 201
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.get("/api/v1/notifications")
    def api_notifications():
        items = pstore.list_notifications(limit=50)
        return jsonify(notifications=items, unread=sum(1 for i in items if not i["is_read"]))

    @app.post("/api/v1/notifications/read")
    def api_notifications_read():
        data = request.get_json() or {}
        nid = data.get("id")
        updated = pstore.mark_notifications_read(nid)
        return jsonify(status="success", marked=updated)

    @app.get("/api/v1/dashboard/summary")
    def api_dashboard_summary():
        incidents = _safe_load_incidents(root, store)
        workflows = pstore.all_workflows()
        status_counts = {"open": 0, "investigating": 0, "resolved": 0, "closed": 0}
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for inc in incidents:
            wf = workflows.get(inc.get("incident_id", ""), {"status": "open"})
            status_counts[wf["status"]] = status_counts.get(wf["status"], 0) + 1
            sev = str(inc.get("severity", "info")).lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
        notifications = pstore.list_notifications(limit=10)
        return jsonify({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "incident_count": len(incidents),
            "status_counts": status_counts,
            "severity_counts": sev_counts,
            "unread_notifications": sum(1 for n in notifications if not n["is_read"]),
            "notifications": notifications,
        })

    # ── Phase 2: Detection Engineering Routes & APIs ─────────────────────

    @app.get("/detection/coverage")
    def detection_coverage_page():
        incidents = _safe_load_incidents(root, store)
        diag = evaluate_rule_diagnostics(root, pstore.list_alert_feedback(), incidents)
        return render_template("coverage.html", active_tab="coverage", diag=diag)

    @app.get("/detection/health")
    def detection_health_page():
        incidents = _safe_load_incidents(root, store)
        feedback = pstore.list_alert_feedback()
        diag = evaluate_rule_diagnostics(root, feedback, incidents)
        return render_template("health.html", active_tab="health", diag=diag, feedback=feedback[:50])

    @app.post("/api/v1/rules/validate")
    def api_validate_sigma():
        data = request.get_json() or {}
        result = validate_sigma_yaml(str(data.get("yaml", "")))
        return jsonify({
            **{k: v for k, v in result.items() if k != "parsed"},
            "title": (result.get("parsed") or {}).get("title", ""),
        })

    @app.post("/api/v1/rules/versions")
    def api_save_rule_version():
        denied = _check_perm("rules_edit")
        if denied:
            return denied
        data = request.get_json() or {}
        raw_yaml = str(data.get("yaml", ""))
        val = validate_sigma_yaml(raw_yaml)
        if not val["valid"] or not val["parsed"]:
            return jsonify(error="; ".join(val["errors"])), 400
        parsed = val["parsed"]
        rule_id = str(parsed.get("id") or data.get("rule_id") or uuid.uuid4())
        rel_path = str(data.get("rel_path") or f"custom/{parsed.get('title', 'rule').lower().replace(' ', '_')[:32]}.yml")
        ver = pstore.save_rule_version(
            rule_id=rule_id,
            title=str(parsed.get("title", "Untitled Rule")),
            rel_path=rel_path,
            yaml_content=raw_yaml,
            status=str(parsed.get("status", "experimental")),
            author=g.actor,
            comment=str(data.get("comment", "Saved via Sigma Rule Studio")),
        )
        store.record(g.actor, f"rule_version:v{ver['version_number']}", rule_id)
        return jsonify(status="success", version=ver), 201

    @app.get("/api/v1/rules/<rule_id>/versions")
    def api_list_rule_versions(rule_id: str):
        return jsonify(versions=pstore.list_rule_versions(rule_id))

    @app.post("/api/v1/rules/replay")
    def api_historical_rule_replay():
        data = request.get_json() or {}
        raw_yaml = str(data.get("yaml", ""))
        preset = str(data.get("dataset", "full_attack_chain"))
        custom_records = data.get("records")
        fixtures = root / "tests" / "fixtures"
        preset_paths = {
            "full_attack_chain": fixtures / "malicious" / "full_attack_chain.json",
            "otrf_sample": fixtures / "public_datasets" / "otrf_attack_sample.json",
            "admin_powershell": fixtures / "benign" / "admin_powershell_session.json",
            "process_tree": root / "examples" / "replay" / "process-tree.json",
        }
        try:
            if isinstance(custom_records, list):
                records = custom_records
            elif preset in preset_paths:
                records = read_records(preset_paths[preset])
            else:
                raise ValueError("Select a dataset preset or supply telemetry records.")
            report = historical_replay_rule(raw_yaml, records)
            return jsonify(status="success", report=report)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    # ── Phase 3: Research Laboratory Routes & APIs ───────────────────────

    @app.get("/research/datasets")
    def datasets_page():
        fixtures = root / "tests" / "fixtures"
        catalog: list[dict[str, Any]] = []
        candidates = [
            ("benchmark_v1", "Labeled Multi-Incident Benchmark v1", "8 alerts across 3 ground-truth cases (with truth.json)", fixtures / "benchmark/v1/alerts.json"),
            ("full_attack_chain", "Enterprise Multi-Stage Intrusion", "20 alerts: MSHTA -> PowerShell -> LSASS -> SERVER01 -> DC01", fixtures / "malicious/full_attack_chain.json"),
            ("admin_powershell", "Benign Administrative PowerShell", "2 routine sysadmin commands on WKS-ADMIN-01", fixtures / "benign/admin_powershell_session.json"),
            ("otrf_sample", "OTRF Public Attack Sample", "Public OTRF Sysmon/Security LSASS extraction events", fixtures / "public_datasets/otrf_attack_sample.json"),
            ("process_tree", "Process Creation Context Replay", "3 Sysmon events (EventID 1 creation + EventID 10 LSASS/write)", root / "examples/replay/process-tree.json"),
        ]
        for cid, title, desc, path in candidates:
            count = 0
            sample_preview = ""
            if path.exists():
                recs = read_records(path)
                count = len(recs)
                sample_preview = json.dumps(recs[:2], indent=2)
            catalog.append({"id": cid, "title": title, "description": desc, "count": count, "path": path.relative_to(root).as_posix(), "preview": sample_preview})
        return render_template("datasets.html", active_tab="datasets", datasets=catalog)

    @app.get("/research/experiments")
    def experiments_page():
        return render_template(
            "experiments.html",
            active_tab="experiments",
            history=pstore.list_experiments(limit=15),
        )

    @app.post("/api/v1/experiments/run")
    def api_run_experiment():
        data = request.get_json() or {}
        preset = str(data.get("dataset_preset", "benchmark_v1"))
        custom_records = data.get("records")
        ground_truth = data.get("ground_truth_groups")
        window = int(data.get("window_minutes", 30))
        gap = int(data.get("gap_minutes", 10))
        if not 1 <= window <= 10080 or not 1 <= gap <= 10080:
            return jsonify(error="Window and gap must be between 1 and 10080 minutes."), 400
        try:
            if isinstance(custom_records, list) and custom_records:
                alerts, rejected = normalize_records(custom_records, source="lab-custom", input_kind=str(data.get("input_kind", "alerts")))
                if not alerts:
                    raise ValueError(f"No valid alerts loaded ({len(rejected)} rejected).")
                name = str(data.get("dataset_name") or f"Custom Dataset ({len(alerts)} alerts)")
                creations: list[Any] = []
                gt = ground_truth if isinstance(ground_truth, list) else None
            else:
                name, alerts, creations, gt = load_experiment_dataset(root, preset)

            report = run_correlation_experiment(
                dataset_name=name,
                alerts=alerts,
                creations=creations,
                ground_truth_groups=gt,
                window_minutes=window,
                gap_minutes=gap,
            )
            saved = pstore.save_experiment(
                dataset_name=name,
                config={"dataset_preset": preset, "window_minutes": window, "gap_minutes": gap},
                results=report,
                actor=g.actor,
            )
            return jsonify(status="success", experiment_id=saved["id"], report=report)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.get("/research/simulator")
    def simulator_page():
        attempts = pstore.list_simulator_attempts(limit=50)
        ttt = summarize_simulator_ttt(attempts)
        return render_template(
            "simulator.html",
            active_tab="simulator",
            scenarios=list_simulator_scenarios(),
            attempts=attempts,
            ttt_summary=ttt,
        )

    @app.post("/api/v1/simulator/start")
    def api_simulator_start():
        data = request.get_json() or {}
        try:
            package = launch_simulator_scenario(
                root,
                scenario_id=str(data.get("scenario_id", "sim-lsass-chain")),
                mode=str(data.get("mode", "aegis_graph")),
            )
            return jsonify(status="success", **package)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/simulator/submit")
    def api_simulator_submit():
        data = request.get_json() or {}
        try:
            hosts_raw = data.get("affected_hosts", [])
            hosts = [h.strip() for h in (hosts_raw.split(",") if isinstance(hosts_raw, str) else hosts_raw) if isinstance(h, str) and h.strip()]
            grade = grade_simulator_submission(
                scenario_id=str(data.get("scenario_id", "")),
                mode=str(data.get("mode", "")),
                participant=str(data.get("participant") or g.actor),
                root_process=str(data.get("root_process", "")),
                affected_hosts=hosts,
                primary_technique=str(data.get("primary_technique", "")),
                verdict=str(data.get("verdict", "true_incident")),
                root_seconds=float(data.get("root_seconds", 1.0)),
                total_seconds=float(data.get("total_seconds", 1.0)),
            )
            saved = pstore.save_simulator_attempt(
                participant=grade["participant"],
                scenario_id=grade["scenario_id"],
                mode=grade["mode"],
                started_at=str(data.get("started_at") or datetime.now(timezone.utc).isoformat()),
                root_seconds=grade["root_seconds"],
                total_seconds=grade["total_seconds"],
                accuracy=grade["accuracy"],
                details=grade["breakdown"],
            )
            ttt = summarize_simulator_ttt(pstore.list_simulator_attempts(limit=100))
            return jsonify(status="success", attempt_id=saved["id"], grade=grade, ttt_summary=ttt), 201
        except (ValueError, TypeError) as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/cases/<cid>/trace")
    def api_trace_root_cause(cid: str):
        data = request.get_json() or {}
        target = data.get("target_node_id")
        bundle = store.bundle(cid)
        if bundle is None:
            inc_dict = next((i for i in _safe_load_incidents(root, store) if i.get("incident_id") == cid), None)
            if not inc_dict:
                return jsonify(error="Case not found"), 404
            inc_obj = Incident.from_dict(inc_dict)
            builder = AttackGraphBuilder()
            bundle = {"incident": inc_dict, "graph": builder.build(inc_obj), "timeline": builder.build_timeline(inc_obj)}
        trace = AttackGraphBuilder.trace_root_cause(bundle["graph"], bundle["timeline"], target_node_id=target)
        return jsonify(status="success", trace=trace)

    # ── Phase 4: Response History & Integrations ─────────────────────────

    @app.get("/response/history")
    def response_history_page():
        return render_template("response_history.html", active_tab="response_history", entries=pstore.list_response_history(100))

    @app.get("/integrations/sources")
    def integrations_sources_page():
        return render_template("integrations_sources.html", active_tab="sources", sources=pstore.list_data_sources())

    @app.get("/integrations/intel")
    def integrations_intel_page():
        iocs = pstore.list_iocs()
        incidents = _safe_load_incidents(root, store)
        matches: list[dict[str, Any]] = []
        for inc in incidents[:10]:
            b = store.bundle(inc["incident_id"]) or {"incident": inc, "graph": inc.get("evidence_graph") or {"nodes": [], "edges": []}}
            for m in match_case_iocs(b, iocs):
                matches.append({"case_id": inc["incident_id"], **m})
        return render_template("integrations_intel.html", active_tab="intel", iocs=iocs, matches=matches, cases=incidents)

    @app.get("/integrations/webhooks")
    def integrations_webhooks_page():
        incidents = _safe_load_incidents(root, store)
        preview_case = incidents[0] if incidents else None
        previews = (
            {
                t: format_outbound_payload(t, preview_case)
                for t in ("jira", "servicenow", "vantage", "revenant")
            }
            if preview_case
            else {}
        )
        return render_template(
            "integrations_webhooks.html",
            active_tab="webhooks",
            webhooks=pstore.list_webhooks(),
            previews=previews,
            cases=incidents,
        )

    @app.post("/api/v1/integrations/ingest")
    def api_ingest_adapted():
        denied = _check_perm("integrations_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        source_type = str(data.get("source_type", "windows_event_log"))
        records = data.get("records")
        if not isinstance(records, list) or not records:
            return jsonify(error="Supply a non-empty JSON records array."), 400
        try:
            adapted, input_kind = normalize_multi_source(source_type, records)
            result = store.replay(
                adapted,
                source=f"adapter:{source_type}",
                environment=str(data.get("environment", "default")),
                input_kind=input_kind,
                config=app.config["AEGIS_CONFIG"],
                actor=g.actor,
            )
            pstore.upsert_data_source(
                source_id=f"src-{source_type}",
                name=source_type.replace("_", " ").title(),
                source_type=source_type,
                endpoint=f"adapter://{source_type}",
                status="healthy",
                last_sync_at=datetime.now(timezone.utc).isoformat(),
            )
            return jsonify(
                status="success",
                adapter=source_type,
                input_kind=input_kind,
                incident_count=len(result["incidents"]),
                **result,
            ), 201
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/integrations/sources")
    def api_save_data_source():
        denied = _check_perm("integrations_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            src = pstore.upsert_data_source(
                source_id=data.get("id"),
                name=str(data.get("name", "")).strip() or "Custom Connector",
                source_type=str(data.get("source_type", "elasticsearch")),
                endpoint=str(data.get("endpoint", "")).strip(),
                index_pattern=str(data.get("index_pattern", "*")).strip(),
                enabled=bool(data.get("enabled", True)),
                status=str(data.get("status", "configured")),
                config=data.get("config") if isinstance(data.get("config"), dict) else {},
            )
            store.record(g.actor, "connector_update", src["id"])
            return jsonify(status="success", source=src)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/integrations/intel")
    def api_add_ioc():
        denied = _check_perm("integrations_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            tags_raw = data.get("tags", [])
            tags = [t.strip() for t in (tags_raw.split(",") if isinstance(tags_raw, str) else tags_raw)]
            ioc = pstore.add_ioc(
                indicator=str(data.get("indicator", "")),
                ioc_type=str(data.get("ioc_type", "ip")),
                threat_level=str(data.get("threat_level", "high")),
                tags=tags,
                source=str(data.get("source", f"Analyst:{g.actor}")),
                description=str(data.get("description", "")),
            )
            store.record(g.actor, "ioc_add", ioc["id"])
            return jsonify(status="success", ioc=ioc), 201
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/integrations/intel/enrich")
    def api_enrich_cases_from_intel():
        denied = _check_perm("investigate")
        if denied:
            return denied
        iocs = pstore.list_iocs()
        now = datetime.now(timezone.utc).isoformat()
        enriched = 0
        total_matches = 0
        for case in store.incidents():
            cid = case["incident_id"]
            bundle = store.bundle(cid)
            if not bundle:
                continue
            hits = match_case_iocs(bundle, iocs)
            nodes = {n["data"]["id"] for n in bundle["graph"].get("nodes", [])}
            for h in hits:
                total_matches += 1
                if h["matched_entity_id"] in nodes:
                    store.enrich(
                        cid,
                        {
                            "entity_id": h["matched_entity_id"],
                            "source": h["source"],
                            "observed_at": now,
                            "attribute": f"threat_intel_{h['ioc_type']}",
                            "value": f"{h['indicator']} ({h['threat_level'].upper()}: {h['description']})",
                        },
                        actor=f"intel:{g.actor}",
                    )
                    enriched += 1
        return jsonify(status="success", matches=total_matches, enriched_observations=enriched)

    @app.post("/api/v1/integrations/webhooks/preview")
    def api_preview_webhook():
        data = request.get_json() or {}
        cid = str(data.get("case_id", ""))
        ttype = str(data.get("target_type", "jira"))
        incidents = _safe_load_incidents(root, store)
        case = next((c for c in incidents if c.get("incident_id") == cid), incidents[0] if incidents else None)
        if not case:
            return jsonify(error="No incident available to preview."), 404
        return jsonify(status="success", target_type=ttype, payload=format_outbound_payload(ttype, case))

    @app.post("/api/v1/integrations/webhooks/send")
    def api_send_webhook():
        denied = _check_perm("integrations_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        url = str(data.get("url", "")).strip()
        ttype = str(data.get("target_type", "webhook"))
        cid = str(data.get("case_id", ""))
        incidents = _safe_load_incidents(root, store)
        case = next((c for c in incidents if c.get("incident_id") == cid), incidents[0] if incidents else None)
        if not case:
            return jsonify(error="Select a case to deliver."), 404
        payload = format_outbound_payload(ttype, case)
        try:
            res = deliver_webhook_payload(url, payload)
            return jsonify(status="success", delivery=res)
        except Exception as exc:
            return jsonify(error=str(exc)), 400

    # ── Phase 5: Administration, RBAC, Workspaces, Settings & Backups ────

    @app.get("/admin/users")
    def admin_users_page():
        return render_template(
            "admin_users.html",
            active_tab="users",
            users=pstore.list_users(),
            roles=VALID_ROLES,
            permissions=ROLE_PERMISSIONS,
            workspaces=pstore.list_workspaces(),
        )

    @app.get("/admin/settings")
    def admin_settings_page():
        return render_template(
            "admin_settings.html",
            active_tab="settings",
            settings=pstore.get_settings(),
            postgres_ddl=POSTGRES_DDL,
            db_path=str(store.path),
        )

    @app.post("/api/v1/admin/users")
    def api_admin_upsert_user():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            user = pstore.upsert_user(
                username=str(data.get("username", "")),
                role=str(data.get("role", "analyst")),
                display_name=str(data.get("display_name", "")),
                workspace=str(data.get("workspace", "default")),
                active=bool(data.get("active", True)),
            )
            store.record(g.actor, f"rbac_user:{user['role']}", user["username"])
            return jsonify(status="success", user=user), 201
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/admin/workspaces")
    def api_admin_create_workspace():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            ws = pstore.create_workspace(
                name=str(data.get("name", "")),
                description=str(data.get("description", "")),
                actor=g.actor,
            )
            store.record(g.actor, "workspace_create", ws["name"])
            return jsonify(status="success", workspace=ws), 201
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/admin/settings")
    def api_admin_update_settings():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            if data.get("storage_backend") == "postgresql" and data.get("postgres_dsn"):
                validate_postgres_dsn(str(data["postgres_dsn"]))
            updated = pstore.update_settings(data, actor=g.actor)
            store.record(g.actor, "settings_update", "platform")
            return jsonify(status="success", settings=updated)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/v1/admin/retention")
    def api_admin_retention():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        dry_run = bool(data.get("dry_run", True))
        days = int(data["days"]) if data.get("days") is not None else None
        report = pstore.enforce_retention(days=days, dry_run=dry_run)
        if not dry_run:
            store.record(g.actor, "retention_prune", f"{report['retention_days']}d")
        return jsonify(status="success", report=report)

    @app.get("/api/v1/admin/backup")
    def api_admin_backup():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        dump = pstore.export_backup()
        resp = jsonify(dump)
        resp.headers["Content-Disposition"] = 'attachment; filename="aegis-platform-backup.json"'
        return resp

    @app.post("/api/v1/admin/restore")
    def api_admin_restore():
        denied = _check_perm("admin_manage")
        if denied:
            return denied
        data = request.get_json() or {}
        try:
            res = pstore.restore_backup(data.get("backup", data), actor=g.actor)
            store.record(g.actor, "backup_restore", "platform")
            return jsonify(res)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
