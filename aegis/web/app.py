"""
aegis.web.app
=============

Flask application factory and API endpoints for the AEGIS Web Interface.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from flask import Flask, g, jsonify, redirect, render_template, request, url_for
import yaml

from aegis.config import AegisConfig
from aegis.correlate.schema import Incident
from aegis.graph.builder import AttackGraphBuilder
from aegis.pipelines.compile import RuleCompiler
from aegis.playbooks.runner import PlaybookRunner, PlaybookSafetyError
import aegis.session_logger as session_logger

logger = logging.getLogger(__name__)


def create_app(
    config: AegisConfig | None = None,
    repo_root: Path | str | None = None,
    test_config: dict[str, Any] | None = None,
) -> Flask:
    """Create and configure the AEGIS Flask web application."""
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent.parent
    templates_dir = Path(__file__).resolve().parent / "templates"
    static_dir = Path(__file__).resolve().parent / "static"

    app = Flask(
        __name__,
        template_folder=str(templates_dir),
        static_folder=str(static_dir),
    )

    if test_config:
        app.config.update(test_config)

    app.config["AEGIS_CONFIG"] = config or AegisConfig()
    app.config["REPO_ROOT"] = root

    from aegis.platform import PlatformStore
    from aegis.web.routes_platform import register_platform
    from aegis.web.workbench import register_workbench
    from aegis.workbench import CaseStore
    store = CaseStore(app.config.get("AEGIS_DB") or os.environ.get("AEGIS_DB") or root / "reports/workbench.sqlite3")
    pstore = PlatformStore(store.path)
    app.config["PLATFORM_STORE"] = pstore
    log_dir = Path(app.config.get("AEGIS_LOG_DIR", root / "logs"))
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
    register_workbench(app, root, store)
    register_platform(app, root, store, pstore)

    # ── Helper Loaders ──────────────────────────────────────────────────

    def _get_incidents() -> list[dict[str, Any]]:
        """Load incidents from reports/incidents.json or compute defaults."""
        saved = store.incidents()
        incidents_file = root / "reports" / "incidents.json"
        if incidents_file.exists():
            try:
                with incidents_file.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list) and len(data) > 0:
                        known = {i["incident_id"] for i in saved}
                        return saved + [i for i in data if i.get("incident_id") not in known]
            except Exception as e:
                logger.warning("Failed to load reports/incidents.json: %s", e)

        return saved

    def _get_rules() -> list[dict[str, Any]]:
        """Discover and load all Sigma rules."""
        rules_dir = root / "rules"
        rules_list: list[dict[str, Any]] = []
        if not rules_dir.exists():
            return rules_list

        for yml_file in sorted(rules_dir.rglob("*.yml")):
            try:
                with yml_file.open("r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if not isinstance(data, dict):
                    continue

                rel_path = yml_file.relative_to(rules_dir).as_posix()
                tags = data.get("tags", [])
                tactics: list[str] = []
                techniques: list[str] = []
                for tag in tags:
                    tag_str = str(tag).lower()
                    if tag_str.startswith("attack.t"):
                        techniques.append(tag_str.replace("attack.", "").upper())
                    elif tag_str.startswith("attack."):
                        tactics.append(tag_str.replace("attack.", "").replace("_", " ").title())

                rules_list.append({
                    "id": data.get("id", rel_path),
                    "title": data.get("title", yml_file.stem),
                    "rel_path": rel_path,
                    "category": rel_path.split("/")[0] if "/" in rel_path else "general",
                    "status": data.get("status", "experimental"),
                    "level": data.get("level", "medium"),
                    "description": data.get("description", "").strip(),
                    "author": data.get("author", "AEGIS Detection Engineering"),
                    "date": str(data.get("date", "")),
                    "tactics": sorted(set(tactics)),
                    "techniques": sorted(set(techniques)),
                    "raw_yaml": yml_file.read_text(encoding="utf-8"),
                })
            except Exception as e:
                logger.warning("Error reading rule %s: %s", yml_file, e)
        return rules_list

    def _get_playbooks() -> list[dict[str, Any]]:
        """Load all response playbooks."""
        pb_dir = root / "aegis" / "playbooks"
        playbooks_list: list[dict[str, Any]] = []
        if not pb_dir.exists():
            return playbooks_list

        for pb_file in sorted(pb_dir.glob("*.yml")):
            try:
                with pb_file.open("r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if isinstance(data, dict):
                    data["filename"] = pb_file.name
                    playbooks_list.append(data)
            except Exception as e:
                logger.warning("Error reading playbook %s: %s", pb_file, e)
        return playbooks_list

    def _get_sessions() -> list[dict[str, Any]]:
        """Load operational session history."""
        log_file = log_dir / "aegis_session.jsonl"
        events: list[dict[str, Any]] = []
        if log_file.exists():
            try:
                with log_file.open("r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            events.append(json.loads(line))
            except Exception as e:
                logger.warning("Error reading session log: %s", e)
        return list(reversed(events))

    # ── Page Routes ─────────────────────────────────────────────────────

    @app.route("/")
    def index():
        return redirect(url_for("workbench", filename="index.html"))

    @app.route("/dashboard")
    def dashboard():
        from aegis.eval.health import evaluate_rule_diagnostics

        incidents = _get_incidents()
        rules = _get_rules()
        playbooks = _get_playbooks()
        sessions = _get_sessions()
        workflows = pstore.all_workflows()

        all_techniques = set()
        all_hosts = set()
        all_users = set()
        total_alerts = 0
        status_counts = {"open": 0, "investigating": 0, "resolved": 0, "closed": 0}
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for inc in incidents:
            all_techniques.update(inc.get("techniques", []))
            all_hosts.update(inc.get("hosts", []))
            all_users.update(inc.get("users", []))
            total_alerts += inc.get("alert_count", len(inc.get("alerts", [])))
            wf = workflows.get(inc.get("incident_id", ""), {"status": "open"})
            status_counts[wf["status"]] = status_counts.get(wf["status"], 0) + 1
            sev = str(inc.get("severity", "info")).lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        diag = evaluate_rule_diagnostics(root, pstore.list_alert_feedback(), incidents)

        return render_template(
            "dashboard.html",
            active_tab="dashboard",
            incidents=incidents,
            workflows=workflows,
            status_counts=status_counts,
            sev_counts=sev_counts,
            diag_summary=diag["summary"],
            telemetry_channels=diag["telemetry_channels"],
            rule_count=len(rules),
            playbook_count=len(playbooks),
            session_count=len(sessions),
            technique_count=len(all_techniques),
            total_alerts=total_alerts,
            host_count=len(all_hosts),
            user_count=len(all_users),
            recent_sessions=sessions[:5],
        )

    @app.route("/incidents")
    @app.route("/investigations/graph")
    def incidents_page():
        from aegis.correlate.scoring import IncidentScorer
        from aegis.ingest.adapters import match_case_iocs

        incidents = _get_incidents()
        selected_id = request.args.get("id")
        selected_inc = None

        if incidents:
            if selected_id:
                for inc in incidents:
                    if inc.get("incident_id") == selected_id:
                        selected_inc = inc
                        break
            if not selected_inc:
                selected_inc = incidents[0]

        graph_data: dict[str, Any] = {"nodes": [], "edges": []}
        timeline: list[dict[str, Any]] = []
        score_explanation: dict[str, Any] | None = None
        root_trace: dict[str, Any] = {"root_nodes": [], "path_nodes": [], "path_edges": [], "steps": []}
        workflow: dict[str, Any] = {"status": "open", "assigned_analyst": "", "resolution_reason": "", "workspace": "default"}
        ioc_matches: list[dict[str, Any]] = []
        notes: list[dict[str, Any]] = []

        if selected_inc:
            try:
                cid = selected_inc.get("incident_id", "")
                inc_obj = Incident.from_dict(selected_inc)
                builder = AttackGraphBuilder()
                graph_data = builder.build(inc_obj)
                timeline = builder.build_timeline(inc_obj)
                score_explanation = IncidentScorer().explain(inc_obj)
                root_trace = AttackGraphBuilder.trace_root_cause(graph_data, timeline)
                workflow = pstore.get_workflow(cid)
                bundle = store.bundle(cid)
                if bundle:
                    notes = bundle.get("notes", [])
                ioc_matches = match_case_iocs({"incident": selected_inc, "graph": graph_data}, pstore.list_iocs())
            except Exception as e:
                logger.error("Error building graph for incident: %s", e)

        return render_template(
            "incidents.html",
            active_tab="incidents",
            incidents=incidents,
            selected_incident=selected_inc,
            graph_json=graph_data,
            timeline=timeline,
            score_explanation=score_explanation,
            root_trace=root_trace,
            workflow=workflow,
            ioc_matches=ioc_matches,
            notes=notes,
            users=pstore.list_users(),
            workspaces=pstore.list_workspaces(),
        )

    @app.route("/correlate")
    def correlate_page():
        fixtures = {
            "full_attack_chain": "tests/fixtures/malicious/full_attack_chain.json",
            "otrf_sample": "tests/fixtures/public_datasets/otrf_attack_sample.json",
            "admin_powershell": "tests/fixtures/benign/admin_powershell_session.json",
        }
        return render_template(
            "correlate.html",
            active_tab="correlate",
            fixtures=fixtures,
        )

    @app.get("/rule-comparison")
    def rule_comparison():
        from aegis.eval.comparison import EXAMPLES
        return render_template("comparison.html", rules=_get_rules(), active_tab="comparison",
                               candidate=(EXAMPLES / "candidate.yml").read_text(encoding="utf8"))

    @app.post("/api/v1/rules/compare")
    def compare_versions():
        from aegis.eval.comparison import EXAMPLES, compare_rules, load_dataset
        payload = request.get_json()
        selected = next((r for r in _get_rules() if r["id"] == payload.get("rule_id")), None)
        if selected is None:
            return jsonify(error="Select a baseline rule from the library"), 400
        dataset = payload.get("dataset")
        try:
            if isinstance(dataset, str) and dataset in {"development", "held-out"}:
                dataset = load_dataset(EXAMPLES / (dataset + ".json"))
            return jsonify(compare_rules(selected["raw_yaml"], payload.get("candidate"), dataset,
                                         app.config["AEGIS_CONFIG"]))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.route("/rules")
    def rules_page():
        rules = _get_rules()
        selected_id = request.args.get("id")
        selected_rule = None
        if rules:
            if selected_id:
                for r in rules:
                    if r["id"] == selected_id:
                        selected_rule = r
                        break
            if not selected_rule:
                selected_rule = rules[0]

        compiled_query = ""
        if selected_rule:
            rule_path = root / "rules" / selected_rule["rel_path"]
            try:
                compiler = RuleCompiler(pipeline_name="sysmon_ecs")
                compiled_query = compiler.compile_rule(rule_path, backend="elasticsearch")
            except Exception as e:
                compiled_query = f"# Compilation error: {e}"

        return render_template(
            "rules.html",
            active_tab="rules",
            rules=rules,
            selected_rule=selected_rule,
            compiled_query=compiled_query,
            rule_versions=pstore.list_rule_versions(selected_rule["id"]) if selected_rule else [],
            all_versions=pstore.list_rule_versions(),
        )

    @app.route("/playbooks")
    def playbooks_page():
        playbooks = _get_playbooks()
        incidents = _get_incidents()
        selected_filename = request.args.get("file")
        selected_pb = None
        if playbooks:
            if selected_filename:
                for pb in playbooks:
                    if pb.get("filename") == selected_filename:
                        selected_pb = pb
                        break
            if not selected_pb:
                selected_pb = playbooks[0]

        return render_template(
            "playbooks.html",
            active_tab="playbooks",
            playbooks=playbooks,
            selected_playbook=selected_pb,
            incidents=incidents,
        )

    @app.route("/sessions")
    @app.route("/admin/audit")
    def sessions_page():
        sessions = _get_sessions()
        return render_template(
            "sessions.html",
            active_tab="sessions",
            sessions=sessions,
            sqlite_audit=store.history(),
        )

    @app.route("/metrics")
    def metrics_page():
        from aegis.eval.benchmark import evaluate

        rules = _get_rules()
        all_techniques: dict[str, list[str]] = {}
        for r in rules:
            for tech in r.get("techniques", []):
                all_techniques.setdefault(tech, []).append(r["title"])

        try:
            benchmark = evaluate(root / "tests" / "fixtures")
        except FileNotFoundError:
            benchmark = None
        recording_file = root / "docs" / "recording-results.json"
        recordings = json.loads(recording_file.read_text(encoding="utf-8")) if recording_file.is_file() else None
        return render_template(
            "metrics.html",
            active_tab="metrics",
            benchmark=benchmark,
            recordings=recordings,
            technique_map=all_techniques,
            total_rules=len(rules),
            experiments=pstore.list_experiments(10),
        )

    # ── API Endpoints ───────────────────────────────────────────────────

    @app.route("/api/incident/<incident_id>/graph", methods=["GET"])
    def api_incident_graph(incident_id: str):
        saved = store.bundle(incident_id)
        if saved:
            return jsonify(saved)
        incidents = _get_incidents()
        for inc_dict in incidents:
            if inc_dict.get("incident_id") == incident_id:
                inc_obj = Incident.from_dict(inc_dict)
                builder = AttackGraphBuilder()
                graph = builder.build(inc_obj)
                timeline = builder.build_timeline(inc_obj)
                return jsonify({
                    "incident": inc_dict,
                    "graph": graph,
                    "timeline": timeline,
                })
        return jsonify({"error": "Incident not found"}), 404

    @app.route("/api/rules/<rule_id>/compile", methods=["GET"])
    def api_compile_rule(rule_id: str):
        rules = _get_rules()
        for r in rules:
            if r["id"] == rule_id:
                rule_path = root / "rules" / r["rel_path"]
                backend = request.args.get("backend", "elasticsearch")
                compiler = RuleCompiler(pipeline_name="sysmon_ecs")
                query = compiler.compile_rule(rule_path, backend=backend)
                return jsonify({"rule_id": rule_id, "query": query, "backend": backend})
        return jsonify({"error": "Rule not found"}), 404

    @app.route("/api/rules/<rule_id>/test", methods=["POST"])
    def api_test_rule(rule_id: str):
        """Test a Sigma rule against its positive and negative test fixtures."""
        from aegis.eval.rule_evaluator import evaluate_detection_block

        rules = _get_rules()
        target_rule = next((r for r in rules if r["id"] == rule_id), None)
        if not target_rule:
            return jsonify({"error": "Rule not found"}), 404

        stem = Path(target_rule["rel_path"]).stem
        fixtures_dir = root / "tests" / "fixtures" / "rules"
        pos_file = fixtures_dir / f"{stem}_positive.json"
        neg_file = fixtures_dir / f"{stem}_negative.json"

        rule_data = yaml.safe_load(target_rule["raw_yaml"])
        detection_block = rule_data.get("detection", {})

        results: dict[str, Any] = {
            "rule_id": rule_id,
            "stem": stem,
            "positive_test": None,
            "negative_test": None,
            "passed": False,
        }

        if pos_file.exists():
            with pos_file.open("r", encoding="utf-8") as f:
                pos_raw = json.load(f)
            pos_events = pos_raw if isinstance(pos_raw, list) else [pos_raw]
            pos_matches = [
                evaluate_detection_block(detection_block, ev) for ev in pos_events
            ]
            results["positive_test"] = {
                "total": len(pos_events),
                "matched": sum(1 for m in pos_matches if m),
                "success": any(pos_matches),
            }

        if neg_file.exists():
            with neg_file.open("r", encoding="utf-8") as f:
                neg_raw = json.load(f)
            neg_events = neg_raw if isinstance(neg_raw, list) else [neg_raw]
            neg_matches = [
                evaluate_detection_block(detection_block, ev) for ev in neg_events
            ]
            results["negative_test"] = {
                "total": len(neg_events),
                "false_positives": sum(1 for m in neg_matches if m),
                "success": not any(neg_matches),
            }

        pos_ok = results["positive_test"]["success"] if results["positive_test"] else False
        neg_ok = results["negative_test"]["success"] if results["negative_test"] else False
        results["passed"] = pos_ok and neg_ok

        return jsonify(results)

    @app.route("/api/playbooks/run", methods=["POST"])
    def api_run_playbook():
        """Run or simulate a playbook execution with safety guardrails."""
        req_data = request.get_json(silent=True) or {}
        filename = req_data.get("filename", "credential_theft.yml")
        hosts = req_data.get("hosts", [])
        users = req_data.get("users", [])
        if not all(isinstance(xs, list) and len(xs) <= 100 and all(isinstance(x, str) and len(x) <= 255 for x in xs) for xs in (hosts, users)):
            return jsonify(error="Invalid playbook target list"), 400
        if not isinstance(filename, str) or filename not in {p.name for p in (root / "aegis/playbooks").glob("*.yml")}:
            return jsonify(error="Unknown playbook"), 400
        if any(type(req_data.get(k, False)) is not bool for k in ("dry_run", "allow_critical_target_override")):
            return jsonify(error="Invalid simulation settings"), 400
        dry_run = req_data.get("dry_run", True)
        perm = "playbook_dry_run" if dry_run else "playbook_live"
        if not pstore.has_permission(g.actor, perm):
            return jsonify(error=f"Role '{pstore.get_role(g.actor)}' lacks permission '{perm}'."), 403
        approved_by = g.actor if not dry_run else None
        allow_critical = bool(req_data.get("allow_critical_target_override", False))
        incident_id = req_data.get("incident_id")

        runner = PlaybookRunner(playbooks_dir=root / "aegis" / "playbooks")
        try:
            plan = runner.run(
                playbook_filename=filename,
                affected_hosts=hosts,
                affected_users=users,
                dry_run=dry_run,
                approved_by=approved_by,
                allow_critical_target_override=allow_critical,
                incident_id=incident_id,
            )
            plan_dict = plan.to_dict()
            has_blocked = any(s.get("status") == "blocked" for s in plan_dict.get("step_results", []))
            pstore.record_response(
                actor=g.actor,
                playbook_filename=filename,
                incident_id=incident_id or "",
                dry_run=dry_run,
                approved_by=approved_by,
                status="partial_blocked" if has_blocked else ("dry_run" if dry_run else "planned"),
                targets={"hosts": hosts, "users": users},
                plan=plan_dict,
            )
            store.record(g.actor, "plan_preview", filename)
            return jsonify({
                "status": "success",
                "plan": plan_dict,
            })
        except PlaybookSafetyError as pse:
            return jsonify({
                "status": "blocked",
                "error": str(pse),
            }), 400
        except Exception as e:
            return jsonify({
                "status": "error",
                "error": str(e),
            }), 500

    @app.route("/api/sessions/note", methods=["POST"])
    def api_add_session_note():
        """Record an analyst shift note."""
        req_data = request.get_json(silent=True) or {}
        note = req_data.get("note")
        operator = g.actor

        if not isinstance(note, str) or not 1 <= len(note.strip()) <= 4000:
            return jsonify({"error": "Note text is required"}), 400

        slogger = session_logger.SessionLogger(log_dir=log_dir)
        entry = slogger.add_note(note=note, author=operator)
        return jsonify({"status": "success", "entry": entry})

    return app
