"""
aegis.web.app
=============

Flask application factory and API endpoints for the AEGIS Web Interface.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, url_for
import yaml

from aegis.config import AegisConfig, CorrelationConfig
from aegis.correlate.engine import CorrelationEngine
from aegis.correlate.schema import Alert, Incident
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

    # ── Helper Loaders ──────────────────────────────────────────────────

    def _get_incidents() -> list[dict[str, Any]]:
        """Load incidents from reports/incidents.json or compute defaults."""
        incidents_file = root / "reports" / "incidents.json"
        if incidents_file.exists():
            try:
                with incidents_file.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list) and len(data) > 0:
                        return data
            except Exception as e:
                logger.warning("Failed to load reports/incidents.json: %s", e)

        # Fallback: Correlate full attack chain fixture
        chain_fixture = root / "tests" / "fixtures" / "malicious" / "full_attack_chain.json"
        if chain_fixture.exists():
            engine = CorrelationEngine(app.config["AEGIS_CONFIG"])
            incidents = engine.process_from_file(chain_fixture)
            return [inc.to_dict() for inc in incidents]
        return []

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
        log_file = root / "logs" / "aegis_session.jsonl"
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
        return redirect(url_for("dashboard"))

    @app.route("/dashboard")
    def dashboard():
        incidents = _get_incidents()
        rules = _get_rules()
        playbooks = _get_playbooks()
        sessions = _get_sessions()

        all_techniques = set()
        all_hosts = set()
        all_users = set()
        total_alerts = 0
        for inc in incidents:
            all_techniques.update(inc.get("techniques", []))
            all_hosts.update(inc.get("hosts", []))
            all_users.update(inc.get("users", []))
            total_alerts += inc.get("alert_count", len(inc.get("alerts", [])))

        return render_template(
            "dashboard.html",
            active_tab="dashboard",
            incidents=incidents,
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
    def incidents_page():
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
        if selected_inc:
            try:
                inc_obj = Incident.from_dict(selected_inc)
                builder = AttackGraphBuilder()
                graph_data = builder.build(inc_obj)
                timeline = builder.build_timeline(inc_obj)
            except Exception as e:
                logger.error("Error building graph for incident: %s", e)

        return render_template(
            "incidents.html",
            active_tab="incidents",
            incidents=incidents,
            selected_incident=selected_inc,
            graph_json=json.dumps(graph_data, default=str),
            timeline=timeline,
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
    def sessions_page():
        sessions = _get_sessions()
        return render_template(
            "sessions.html",
            active_tab="sessions",
            sessions=sessions,
        )

    @app.route("/metrics")
    def metrics_page():
        rules = _get_rules()
        all_techniques: dict[str, list[str]] = {}
        for r in rules:
            for tech in r.get("techniques", []):
                all_techniques.setdefault(tech, []).append(r["title"])

        return render_template(
            "metrics.html",
            active_tab="metrics",
            technique_map=all_techniques,
            total_rules=len(rules),
        )

    # ── API Endpoints ───────────────────────────────────────────────────

    @app.route("/api/correlate", methods=["POST"])
    def api_correlate():
        """Run correlation engine dynamically via JSON payload."""
        req_data = request.get_json(silent=True) or {}
        window_minutes = int(req_data.get("window_minutes", 30))
        gap_minutes = int(req_data.get("gap_minutes", 10))
        dataset_preset = req_data.get("dataset_preset")
        raw_alerts_data = req_data.get("alerts")

        alerts_list: list[Alert] = []

        if raw_alerts_data and isinstance(raw_alerts_data, list):
            for item in raw_alerts_data:
                alerts_list.append(Alert.from_dict(item))
        elif dataset_preset:
            file_map: dict[str, Path | list[Path]] = {
                "full_attack_chain": root / "tests" / "fixtures" / "malicious" / "full_attack_chain.json",
                "otrf_sample": root / "tests" / "fixtures" / "public_datasets" / "otrf_attack_sample.json",
                "admin_powershell": root / "tests" / "fixtures" / "benign" / "admin_powershell_session.json",
                "mixed": [
                    root / "tests" / "fixtures" / "malicious" / "full_attack_chain.json",
                    root / "tests" / "fixtures" / "benign" / "admin_powershell_session.json",
                ],
            }
            target = file_map.get(dataset_preset)
            if isinstance(target, list):
                for p in target:
                    if p.exists():
                        with p.open("r", encoding="utf-8") as f:
                            alerts_list.extend([Alert.from_dict(d) for d in json.load(f)])
            elif isinstance(target, Path) and target.exists():
                with target.open("r", encoding="utf-8") as f:
                    alerts_list = [Alert.from_dict(d) for d in json.load(f)]
        else:
            return jsonify({"error": "No alerts provided or valid dataset_preset selected"}), 400

        t0 = time.time()
        cfg = AegisConfig(
            correlation=CorrelationConfig(
                window_minutes=window_minutes,
                gap_timeout_minutes=gap_minutes,
            )
        )
        engine = CorrelationEngine(cfg)
        incidents = engine.process(alerts_list)
        dur = time.time() - t0

        raw_count = len(alerts_list)
        inc_count = len(incidents)
        noise_red = ((raw_count - inc_count) / raw_count * 100) if raw_count else 0.0
        ratio = f"{raw_count / inc_count:.1f}:1" if inc_count else "N/A"

        out_incidents = [inc.to_dict() for inc in incidents]

        return jsonify({
            "status": "success",
            "duration_s": round(dur, 4),
            "raw_alert_count": raw_count,
            "incident_count": inc_count,
            "noise_reduction_pct": round(noise_red, 1),
            "compression_ratio": ratio,
            "incidents": out_incidents,
        })

    @app.route("/api/incident/<incident_id>/graph", methods=["GET"])
    def api_incident_graph(incident_id: str):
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
        dry_run = bool(req_data.get("dry_run", True))
        approved_by = req_data.get("approved_by")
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
            return jsonify({
                "status": "success",
                "plan": plan.to_dict(),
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
        note = req_data.get("note", "").strip()
        operator = req_data.get("operator", "web_analyst").strip()

        if not note:
            return jsonify({"error": "Note text is required"}), 400

        slogger = session_logger.SessionLogger(log_dir=root / "logs")
        entry = slogger.add_note(note=note, author=operator)
        return jsonify({"status": "success", "entry": entry})

    return app
