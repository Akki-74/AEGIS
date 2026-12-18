"""Professional HTML and pure-Python PDF incident investigation report generators."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any


def _safe_str(value: Any, default: str = "-") -> str:
    if value is None or value == "":
        return default
    return str(value)


def _format_list(items: list[Any] | None, empty: str = "None") -> str:
    if not items:
        return empty
    return ", ".join(str(x) for x in items)


def render_case_html_report(
    bundle: dict[str, Any],
    *,
    workflow: dict[str, Any] | None = None,
    score_explanation: dict[str, Any] | None = None,
    response_history: list[dict[str, Any]] | None = None,
) -> str:
    """Render a self-contained, print-ready HTML investigation dossier."""
    inc = bundle.get("incident", {})
    notes = bundle.get("notes", [])
    timeline = bundle.get("timeline", [])
    graph = bundle.get("graph", {})
    cid = _safe_str(inc.get("incident_id"))
    sev = _safe_str(inc.get("severity"), "info").upper()
    score_100 = round(float(inc.get("score", 0.0)) * 100, 1)
    wf = workflow or {"status": "open", "assigned_analyst": "Unassigned", "resolution_reason": ""}

    factor_rows = ""
    if score_explanation:
        for f in score_explanation.get("factors", []):
            factor_rows += (
                f"<tr><td>{escape(_safe_str(f.get('label')))}</td>"
                f"<td class='num'>+{escape(_safe_str(f.get('points')))} / {escape(_safe_str(f.get('max_points')))}</td>"
                f"<td>{escape(_safe_str(f.get('detail')))}</td></tr>"
            )
    else:
        for k, v in (inc.get("score_factors") or {}).items():
            factor_rows += (
                f"<tr><td>{escape(k.replace('_', ' ').title())}</td>"
                f"<td class='num'>+{round(float(v) * 100, 1)}</td>"
                f"<td>Weighted dimension contribution</td></tr>"
            )

    timeline_rows = ""
    for ev in timeline:
        timeline_rows += (
            f"<tr><td class='mono'>{escape(_safe_str(ev.get('timestamp'))[:19])}</td>"
            f"<td><span class='badge sev-{escape(_safe_str(ev.get('severity'), 'info').lower())}'>{escape(_safe_str(ev.get('severity')).upper())}</span></td>"
            f"<td>{escape(_safe_str(ev.get('rule_name') or ev.get('rule_id')))}</td>"
            f"<td class='mono'>{escape(_format_list(ev.get('techniques')))}</td>"
            f"<td class='mono'>{escape(_safe_str(ev.get('hostname')))}</td>"
            f"<td class='mono'>{escape(_safe_str(ev.get('username') or ev.get('user')))}</td></tr>"
        )

    edge_rows = ""
    for edge in graph.get("edges", []):
        d = edge.get("data", {})
        reasons = "; ".join(str(r.get("reason", "")) for r in d.get("evidence_records", []) if r.get("reason"))
        edge_rows += (
            f"<tr><td class='mono'>{escape(_safe_str(d.get('link_type')))}</td>"
            f"<td class='mono'>{escape(_safe_str(d.get('source')))}</td>"
            f"<td class='mono'>{escape(_safe_str(d.get('target')))}</td>"
            f"<td>{escape(_safe_str(reasons, 'Shared entity or temporal proximity'))}</td></tr>"
        )

    note_items = ""
    for n in notes:
        note_items += (
            f"<div class='note'><strong>{escape(_safe_str(n.get('actor') or n.get('author'), 'Analyst'))}</strong> "
            f"<span class='mono muted'>({escape(_safe_str(n.get('created_at') or n.get('timestamp'))[:19])})</span>"
            f"<p>{escape(_safe_str(n.get('message')))}</p></div>"
        )
    if not note_items:
        note_items = "<p class='muted'>No analyst investigation notes recorded.</p>"

    pb_items = ""
    for r in response_history or []:
        pb_items += (
            f"<tr><td class='mono'>{escape(_safe_str(r.get('created_at'))[:19])}</td>"
            f"<td class='mono'>{escape(_safe_str(r.get('playbook_filename')))}</td>"
            f"<td>{'DRY-RUN' if r.get('dry_run', True) else 'PLANNED'}</td>"
            f"<td>{escape(_safe_str(r.get('approved_by') or r.get('actor')))}</td>"
            f"<td>{escape(_safe_str(r.get('status')))}</td></tr>"
        )

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AEGIS Case Dossier — {escape(cid[:16])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
  .sheet {{ max-width: 1040px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 36px; box-shadow: 0 10px 25px rgba(15,23,42,.06); }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 18px; margin-bottom: 24px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.55rem; color: #0f172a; }}
  h2 {{ font-size: 1.05rem; text-transform: uppercase; letter-spacing: .04em; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 26px 0 12px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85em; }}
  .muted {{ color: #64748b; font-size: 0.88em; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; background: #f8fafc; }}
  .kpi label {{ display: block; font-size: 0.72rem; text-transform: uppercase; color: #475569; font-weight: 700; }}
  .kpi strong {{ font-size: 1.25rem; color: #0f172a; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 0.88rem; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-size: 0.75rem; text-transform: uppercase; color: #334155; }}
  td.num {{ text-align: right; font-weight: 700; font-family: monospace; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; color: #fff; background: #475569; }}
  .sev-critical {{ background: #dc2626; }} .sev-high {{ background: #ea580c; }} .sev-medium {{ background: #d97706; }} .sev-low {{ background: #2563eb; }}
  .note {{ border-left: 3px solid #0284c7; background: #f8fafc; padding: 10px 14px; margin-bottom: 10px; border-radius: 0 6px 6px 0; }}
  .note p {{ margin: 4px 0 0; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .sheet {{ border: none; box-shadow: none; padding: 12px; }} }}
</style>
</head>
<body>
<div class="sheet">
  <header>
    <div>
      <h1>AEGIS Security Investigation Report</h1>
      <div class="mono muted">Case ID: {escape(cid)} · Revision {escape(_safe_str(inc.get('revision'), '1'))}</div>
      <div class="muted">Generated: {escape(generated)}</div>
    </div>
    <div style="text-align:right">
      <div class="badge sev-{escape(sev.lower())}" style="font-size:0.9rem;padding:5px 12px;">{escape(sev)} ({score_100}/100)</div>
      <div class="muted" style="margin-top:6px;">Status: <strong>{escape(_safe_str(wf.get('status'), 'open').upper())}</strong></div>
      <div class="muted">Assignee: <strong>{escape(_safe_str(wf.get('assigned_analyst'), 'Unassigned'))}</strong></div>
    </div>
  </header>

  <div class="grid">
    <div class="kpi"><label>Correlated Alerts</label><strong>{escape(_safe_str(inc.get('alert_count', len(inc.get('alerts', [])))))}</strong></div>
    <div class="kpi"><label>Affected Hosts</label><strong>{len(inc.get('hosts', []))}</strong><div class="mono muted">{escape(_format_list(inc.get('hosts')))}</div></div>
    <div class="kpi"><label>Observed Accounts</label><strong>{len(inc.get('users', []))}</strong><div class="mono muted">{escape(_format_list(inc.get('users')))}</div></div>
    <div class="kpi"><label>ATT&CK Techniques</label><strong>{len(inc.get('techniques', []))}</strong><div class="mono muted">{escape(_format_list(inc.get('techniques')))}</div></div>
  </div>

  <p><strong>Time Window:</strong> <span class="mono">{escape(_safe_str(inc.get('start_time')))}</span> to <span class="mono">{escape(_safe_str(inc.get('end_time')))}</span></p>
  {f"<p><strong>Resolution Reason:</strong> {escape(_safe_str(wf.get('resolution_reason')))}</p>" if wf.get('resolution_reason') else ""}

  <h2>Explainable Risk Score Breakdown</h2>
  <table>
    <thead><tr><th>Scoring Dimension</th><th style="text-align:right">Contribution</th><th>Analytical Rationale</th></tr></thead>
    <tbody>{factor_rows or '<tr><td colspan="3">No factor breakdown stored.</td></tr>'}</tbody>
  </table>

  <h2>Chronological Event Timeline</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Rule</th><th>Techniques</th><th>Host</th><th>User</th></tr></thead>
    <tbody>{timeline_rows or '<tr><td colspan="6">No timeline events.</td></tr>'}</tbody>
  </table>

  <h2>Causal & Entity Provenance Edges</h2>
  <table>
    <thead><tr><th>Link Type</th><th>Source Entity</th><th>Target Entity</th><th>Evidence Justification</th></tr></thead>
    <tbody>{edge_rows or '<tr><td colspan="4">No provenance edges.</td></tr>'}</tbody>
  </table>

  <h2>Analyst Investigation Notes</h2>
  {note_items}

  {f"<h2>Response & Containment Actions</h2><table><thead><tr><th>Time</th><th>Playbook</th><th>Mode</th><th>Actor / Approver</th><th>Status</th></tr></thead><tbody>{pb_items}</tbody></table>" if pb_items else ""}
</div>
</body>
</html>"""


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_lines(text: str, width: int = 86) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    cur = words[0]
    for word in words[1:]:
        if len(cur) + 1 + len(word) <= width:
            cur += " " + word
        else:
            lines.append(cur)
            cur = word
    lines.append(cur)
    return lines


def render_case_pdf_report(
    bundle: dict[str, Any],
    *,
    workflow: dict[str, Any] | None = None,
    score_explanation: dict[str, Any] | None = None,
) -> bytes:
    """Generate a valid, zero-dependency multi-page PDF 1.4 incident dossier."""
    inc = bundle.get("incident", {})
    notes = bundle.get("notes", [])
    timeline = bundle.get("timeline", [])
    graph = bundle.get("graph", {})
    wf = workflow or {"status": "open", "assigned_analyst": "Unassigned", "resolution_reason": ""}

    lines: list[tuple[str, int, str]] = [
        ("F2", 16, "AEGIS SECURITY OPERATIONS - INCIDENT INVESTIGATION REPORT"),
        ("F1", 10, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"),
        ("F1", 10, "-" * 86),
        ("F2", 12, "1. EXECUTIVE CASE SUMMARY"),
        ("F1", 10, f"Case ID: {_safe_str(inc.get('incident_id'))} (Revision {_safe_str(inc.get('revision'), '1')})"),
        ("F1", 10, f"Severity: {_safe_str(inc.get('severity')).upper()}   |   Risk Score: {round(float(inc.get('score', 0.0)) * 100, 1)} / 100"),
        ("F1", 10, f"Case Status: {_safe_str(wf.get('status'), 'open').upper()}   |   Assignee: {_safe_str(wf.get('assigned_analyst'), 'Unassigned')}"),
        ("F1", 10, f"Time Range: {_safe_str(inc.get('start_time'))} -> {_safe_str(inc.get('end_time'))}"),
        ("F1", 10, f"Affected Hosts ({len(inc.get('hosts', []))}): {_format_list(inc.get('hosts'))}"),
        ("F1", 10, f"Observed Accounts ({len(inc.get('users', []))}): {_format_list(inc.get('users'))}"),
        ("F1", 10, f"ATT&CK Techniques ({len(inc.get('techniques', []))}): {_format_list(inc.get('techniques'))}"),
    ]
    if wf.get("resolution_reason"):
        for wline in _wrap_lines(f"Resolution Reason: {wf['resolution_reason']}"):
            lines.append(("F1", 10, wline))

    lines.append(("F1", 10, ""))
    lines.append(("F2", 12, "2. EXPLAINABLE RISK SCORE BREAKDOWN"))
    if score_explanation:
        for factor in score_explanation.get("factors", []):
            lines.append(("F1", 10, f"  + {factor.get('points'):>4} / {factor.get('max_points')}  {factor.get('label')}"))
            for wline in _wrap_lines(f"      Basis: {factor.get('detail', '')}", 82):
                lines.append(("F1", 9, wline))
    else:
        for k, v in (inc.get("score_factors") or {}).items():
            lines.append(("F1", 10, f"  + {round(float(v) * 100, 1):>4}  {k.replace('_', ' ').title()}"))

    lines.append(("F1", 10, ""))
    lines.append(("F2", 12, f"3. CHRONOLOGICAL EVENT TIMELINE ({len(timeline)} EVENTS)"))
    for ev in timeline:
        ts = _safe_str(ev.get("timestamp"))[:19]
        sev = _safe_str(ev.get("severity"), "info").upper()
        rule = _safe_str(ev.get("rule_name") or ev.get("rule_id"))
        tech = _format_list(ev.get("techniques"), "-")
        host = _safe_str(ev.get("hostname"), "-")
        for idx, wline in enumerate(_wrap_lines(f"[{ts}] [{sev}] {rule} | Host: {host} | Tech: {tech}", 86)):
            lines.append(("F1", 9, wline if idx == 0 else "    " + wline))

    lines.append(("F1", 10, ""))
    edges = graph.get("edges", [])
    lines.append(("F2", 12, f"4. EVIDENCE PROVENANCE GRAPH ({len(edges)} RELATIONSHIPS)"))
    for edge in edges:
        d = edge.get("data", {})
        reasons = "; ".join(str(r.get("reason", "")) for r in d.get("evidence_records", []) if r.get("reason"))
        text = f"* {_safe_str(d.get('link_type'))}: {_safe_str(d.get('source'))} -> {_safe_str(d.get('target'))}"
        if reasons:
            text += f" ({reasons})"
        for idx, wline in enumerate(_wrap_lines(text, 86)):
            lines.append(("F1", 9, wline if idx == 0 else "  " + wline))

    lines.append(("F1", 10, ""))
    lines.append(("F2", 12, f"5. ANALYST NOTES ({len(notes)})"))
    if notes:
        for n in notes:
            header = f"- {_safe_str(n.get('actor') or n.get('author'), 'Analyst')} @ {_safe_str(n.get('created_at'))[:19]}:"
            lines.append(("F1", 9, header))
            for wline in _wrap_lines(f"  {_safe_str(n.get('message'))}", 84):
                lines.append(("F1", 9, wline))
    else:
        lines.append(("F1", 9, "  No analyst notes recorded."))

    # Paginate into 54-line pages on US Letter (612 x 792 pt)
    page_size = 52
    pages_content: list[bytes] = []
    for start in range(0, len(lines), page_size):
        chunk = lines[start : start + page_size]
        cmds = ["BT"]
        y = 750
        for font, size, txt in chunk:
            cmds.append(f"/{font} {size} Tf")
            cmds.append(f"1 0 0 1 45 {y} Tm ({_pdf_escape(txt)}) Tj")
            y -= 13 if size <= 10 else 17
        cmds.append("ET")
        pages_content.append("\n".join(cmds).encode("latin-1", "replace"))

    # Build PDF object stream table: 1 Catalog, 2 Pages, 3 Font Regular, 4 Font Bold, then pairs (Page, Content)
    objs: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",  # Placeholder for Pages dict
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>",
    ]
    page_refs: list[str] = []
    for content_bytes in pages_content:
        page_obj_id = len(objs) + 1
        content_obj_id = page_obj_id + 1
        page_refs.append(f"{page_obj_id} 0 R")
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj_id} 0 R >>".encode("ascii")
        )
        objs.append(
            f"<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii") + content_bytes + b"\nendstream"
        )
    objs[1] = f"<< /Type /Pages /Kids [{' '.join(page_refs)}] /Count {len(page_refs)} >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, body in enumerate(objs, 1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)
