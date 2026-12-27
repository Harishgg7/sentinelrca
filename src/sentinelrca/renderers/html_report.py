"""Self-contained single-file HTML renderer matching the clean SentinelRCA console."""

from __future__ import annotations

import html
import json

from sentinelrca.models.package import ApprovalPackage
from sentinelrca.models.trace import ReasoningTrace


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""))


def render_approval_package_html(package: ApprovalPackage, trace: ReasoningTrace | None = None) -> str:
    """Render a calm, monochrome-first, zero-server HTML approval package."""
    p = package
    sev_color = {
        "SEV1": "#ef4444",
        "SEV2": "#f59e0b",
        "SEV3": "#60a5fa",
        "SEV4": "#84848e",
        "INFO": "#10b981",
    }.get(p.detection.severity, "#84848e")

    conf_pct = round(p.summary.confidence * 100)
    conf_color = "#10b981" if conf_pct >= 78 else ("#f59e0b" if conf_pct >= 55 else "#ef4444")

    causal_html = ""
    for link in p.diagnosis.causal_chain:
        role_color = {"root_cause": "#ef4444", "propagation": "#f59e0b", "symptom": "#60a5fa"}.get(link.role, "#84848e")
        ev_chips = " ".join(f'<code class="chip">{_esc(eid)}</code>' for eid in link.evidence_ids)
        v_mark = "Citation checked" if link.verified else "Needs corroboration"
        v_cls = "ok" if link.verified else "warn-t"
        causal_html += f"""
        <div class="ledger-row">
          <div class="ledger-meta">
            <div style="color:{role_color};font-weight:600;font-size:12px">{_esc(link.role.replace('_', ' ').title())}</div>
            <div class="mono muted">{_esc(link.component)}</div>
          </div>
          <div class="ledger-body">
            <p>{_esc(link.description)}</p>
            <div class="chip-row">{ev_chips}<span class="verify {v_cls}">{v_mark}</span></div>
          </div>
        </div>"""

    remediation_html = ""
    if p.remediation:
        r = p.remediation
        strat = f" · {_esc(r.patch_strategy.replace('_', ' '))}" if r.patch_strategy else ""
        diff_block = ""
        if r.minimal_diff:
            lines = []
            for idx, ln in enumerate(r.minimal_diff.splitlines(), start=1):
                cls = "diff-add" if ln.startswith("+") and not ln.startswith("+++") else (
                    "diff-del" if ln.startswith("-") and not ln.startswith("---") else (
                        "diff-hdr" if ln.startswith("@@") or ln.startswith("---") or ln.startswith("+++") else ""
                    )
                )
                lines.append(f'<div class="diff-ln {cls}"><span class="gutter">{idx}</span><span>{_esc(ln or " ")}</span></div>')
            diff_block = f'<div class="diff-wrap"><div class="diff-bar"><span>{_esc(r.target_file or "proposed.patch")}</span><span class="warn-t">READ-ONLY PREVIEW</span></div>{"".join(lines)}</div>'
        impacted_chips = " ".join(f'<code class="chip">{_esc(c)}</code>' for c in r.impacted_components)
        support_chips = " ".join(f'<code class="chip">{_esc(eid)}</code>' for eid in r.supporting_evidence_ids)
        rem_meta_parts = []
        if impacted_chips:
            rem_meta_parts.append(f'<div class="chip-row" style="margin:6px 0"><span class="muted-sm">Impacted:</span>{impacted_chips}</div>')
        if support_chips:
            rem_meta_parts.append(f'<div class="chip-row" style="margin:6px 0"><span class="muted-sm">Evidence:</span>{support_chips}</div>')
        rem_meta_html = "".join(rem_meta_parts)
        rationale_html = f"""
          <div class="kv" style="margin:12px 0 14px">
            <div><div class="muted-sm">Justification</div><div>{_esc(r.justification or '—')}</div></div>
            <div><div class="muted-sm">Alternative rejected</div><div>{_esc(r.alternative_rejected or '—')}</div></div>
            <div><div class="muted-sm">Expected downtime</div><div>{_esc(r.expected_downtime or '—')}</div></div>
          </div>"""
        risks_html = "".join(
            f'<li><span class="mono" style="font-size:10.5px;font-weight:600">[{_esc(risk.likelihood.upper())}] · Impact: {_esc(risk.impact.upper())}</span> '
            f'{_esc(risk.description)}'
            f'<div class="muted-sm" style="margin-top:2px">Mitigation: {_esc(risk.mitigation)}</div></li>'
            for risk in r.risks
        )
        imp = r.impact_assessment
        impact_html = (
            f"""
            <div><div class="muted-sm">Blast radius &amp; scope</div><div>{_esc(imp.scope)}</div></div>
            <div style="margin-top:8px"><div class="muted-sm">SLA impact</div><div>{_esc(imp.sla_impact)}</div></div>
            <div style="margin-top:8px"><div class="muted-sm">Operational effect</div><div>{_esc(imp.operational_effect)}</div></div>
            <div style="margin-top:8px"><div class="muted-sm">If deferred / rejected</div><div>{_esc(imp.inaction_consequence)}</div></div>"""
            if imp
            else f'<div>{_esc(r.expected_downtime or "Scoped to impacted components.")}</div>'
        )
        remediation_html = f"""
        <section class="section">
          <div class="row-between">
            <h2>Proposed change</h2>
            <span class="mono muted-sm">{_esc(r.label)} · {_esc(r.fix_type.replace('_', ' '))}{strat}</span>
          </div>
          <p class="title-sm">{_esc(r.title)}</p>
          <p class="body-p">{_esc(r.change_description)}</p>
          <p class="mono muted-sm">repo: {_esc(r.target_repository or '—')} &nbsp;·&nbsp; file: {_esc(r.target_file or '—')}</p>
          {rem_meta_html}
          {rationale_html}
          {diff_block}
          <div class="grid-2x2" style="margin-top:16px;margin-bottom:0">
            <div class="cell"><h3>Impact</h3>{impact_html}</div>
            <div class="cell"><h3>Risks</h3><ul>{risks_html}</ul></div>
            <div class="cell"><h3>Validation approach</h3><ul>{"".join(f"<li>{_esc(x)}</li>" for x in r.validation_plan)}</ul></div>
            <div class="cell"><h3>Rollback considerations</h3><ul>{"".join(f"<li>{_esc(x)}</li>" for x in r.rollback_plan)}</ul></div>
          </div>
        </section>"""

    uncertainty_html = ""
    if p.diagnosis.honest_uncertainty.is_uncertain:
        u = p.diagnosis.honest_uncertainty
        reason_text = u.reason or "Not enough evidence for a high-confidence answer"
        missing_html = (
            f'<div class="muted-sm" style="margin-top:6px">Missing evidence:</div><ul>{"".join(f"<li>{_esc(m)}</li>" for m in u.missing_evidence[:5])}</ul>'
            if u.missing_evidence
            else ""
        )
        checks_html = (
            f'<div class="muted-sm" style="margin-top:8px">Recommended next checks:</div><ul>{"".join(f"<li>{_esc(c)}</li>" for c in u.recommended_next_checks[:5])}</ul>'
            if u.recommended_next_checks
            else ""
        )
        uncertainty_html = f"""
        <div class="notice">
          <div class="warn-t" style="font-weight:600;margin-bottom:4px">{_esc(reason_text)}</div>
          {missing_html}
          {checks_html}
        </div>"""

    sec = p.security_audit
    inj_html = ""
    if sec.prompt_injections_detected:
        inj_chips = " ".join(
            f'<code class="chip err-chip">{_esc(f.evidence_id)} · {_esc("Approval bypass attempt" if f.category == "gate_bypass_attempt" else f.category.replace("_", " "))}</code>'
            for f in sec.prompt_injections_detected
        )
        inj_html = f"""
        <div class="notice err-notice">
          <div class="err-t" style="font-weight:600;margin-bottom:6px">Untrusted data tried to redirect the agent — all directives were ignored</div>
          <div>{inj_chips}</div>
        </div>"""

    det = p.detection
    dup_text = ", ".join(_esc(a) for a in det.duplicate_alert_ids) if det.duplicate_alert_ids else "None"
    noise_text = ", ".join(_esc(a) for a in det.suppressed_noise_ids) if det.suppressed_noise_ids else "None"
    detection_details_html = f"""
    <section class="section">
      <h2>Detection &amp; severity</h2>
      <div class="kv">
        <div><div class="muted-sm">Severity justification</div><div>{_esc(det.severity_justification)}</div></div>
        <div><div class="muted-sm">SLA impact</div><div>{_esc(det.sla_impact)}</div></div>
        <div><div class="muted-sm">Duplicate alerts deduplicated ({len(det.duplicate_alert_ids)})</div><div class="mono">{dup_text}</div></div>
        <div><div class="muted-sm">Suppressed noise alerts ({len(det.suppressed_noise_ids)})</div><div class="mono">{noise_text}</div></div>
      </div>
    </section>"""

    hypotheses_html = ""
    if p.investigation.hypotheses:
        hyp_rows = ""
        for h in p.investigation.hypotheses:
            h_cls = "ok" if h.status == "confirmed" else ("warn-t" if h.status == "inconclusive" else "muted")
            sup_chips = " ".join(f'<code class="chip">{_esc(eid)}</code>' for eid in h.supporting_evidence_ids)
            ref_chips = " ".join(f'<code class="chip err-chip">{_esc(eid)}</code>' for eid in h.refuting_evidence_ids)
            ev_line = ""
            if sup_chips or ref_chips:
                parts = []
                if sup_chips:
                    parts.append(f'<span class="muted-sm">supports:</span> {sup_chips}')
                if ref_chips:
                    parts.append(f'<span class="muted-sm">refutes:</span> {ref_chips}')
                ev_line = f'<div class="chip-row" style="margin-top:6px">{" &nbsp; ".join(parts)}</div>'
            hyp_rows += f"""
            <div class="ledger-row">
              <div class="ledger-meta">
                <div class="mono" style="font-size:11.5px;font-weight:600">{_esc(h.hypothesis_id)}</div>
                <div class="{h_cls}" style="font-size:11.5px">{_esc(h.status.upper())} ({round(h.score * 100)}%)</div>
              </div>
              <div class="ledger-body">
                <p><strong>{_esc(h.statement)}</strong></p>
                <p class="muted">{_esc(h.rationale)}</p>
                {ev_line}
              </div>
            </div>"""
        hypotheses_html = f"""
        <details style="margin-top:16px">
          <summary>Hypotheses evaluated ({len(p.investigation.hypotheses)})</summary>
          <div class="ledger" style="margin-top:8px">{hyp_rows}</div>
        </details>"""

    timeline_html = ""
    if p.investigation.timeline:
        tl_rows = "".join(
            f"""<div class="ledger-row" style="padding:10px 16px"><div class="ledger-meta"><div class="mono muted-sm">{_esc(ev.timestamp)}</div><div class="mono muted-sm">{_esc(ev.component)} · {_esc(ev.category)}</div></div><div class="ledger-body"><p style="margin:0">{_esc(ev.summary)}{f' <code class="chip">{_esc(ev.evidence_id)}</code>' if ev.evidence_id else ""}</p></div></div>"""
            for ev in p.investigation.timeline
        )
        timeline_html = f"""
        <details style="margin-top:10px">
          <summary>Event timeline ({len(p.investigation.timeline)} events)</summary>
          <div class="ledger" style="margin-top:8px">{tl_rows}</div>
        </details>"""

    limitations_html = ""
    if p.limitations:
        limitations_html = f"""
        <div class="notice" style="margin-top:16px">
          <strong>Limitations</strong>
          <ul>{"".join(f"<li>{_esc(lim)}</li>" for lim in p.limitations)}</ul>
        </div>"""

    loops_html = ""
    feedback_outcome = (p.previous_run_diff or {}).get("human_feedback_outcome") if p.previous_run_diff else None
    if p.investigation.loop_history:
        feedback_li = f"<li><strong>Reviewer check outcome:</strong> {_esc(feedback_outcome)}</li>" if feedback_outcome else ""
        loops_html = '<div class="notice" style="margin-top:16px"><strong>Recorded feedback loops</strong><ul>' + "".join(
            f"<li><code class='mono'>Loop #{lp.iteration}</code> ({_esc(lp.from_stage)} → {_esc(lp.to_stage)}, {_esc(lp.trigger)}): {_esc(lp.reason)}</li>"
            for lp in p.investigation.loop_history
        ) + feedback_li + "</ul></div>"

    evidence_rows = "".join(
        f"""<details class="ev-item"><summary><code class="mono">{_esc(ev.evidence_id)}</code> · {_esc(ev.source_type)} · <span class="muted">{_esc(ev.source_ref)}</span>{" <span class='err-t mono' style='margin-left:8px'>[injection flagged]</span>" if ev.injection_flagged else ""}{f" <span class='muted mono' style='margin-left:8px'>[{ev.redactions_applied} redacted]</span>" if ev.redactions_applied else ""}</summary><pre>{_esc(ev.content)}</pre></details>"""
        for ev in p.evidence_catalog
    )

    raw_json_esc = _esc(json.dumps(p.model_dump(), indent=2))
    trace_count = len(trace.events) if trace else 0

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SentinelRCA — {_esc(p.incident_id)}</title>
<style>
  :root {{ --bg:#0a0a0b; --surface:#121215; --subtle:#0f0f11; --code:#0d0d10; --text:#ededef; --sec:#c4c4cc; --muted:#84848e; --border:#232327; --border2:#323238; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:"IBM Plex Sans",Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; -webkit-font-smoothing:antialiased; }}
  .topbar {{ border-bottom:1px solid var(--border); background:var(--surface); padding:14px 24px; display:flex; justify-content:space-between; align-items:center; }}
  .brand {{ font-weight:600; font-size:14px; letter-spacing:-0.015em; }}
  .pill {{ background:var(--subtle); border:1px solid var(--border); padding:2px 8px; border-radius:4px; font-size:11px; color:var(--muted); margin-left:8px; }}
  main {{ max-width:920px; margin:0 auto; padding:36px 24px 80px; }}
  .kicker {{ font-family:"IBM Plex Mono",ui-monospace,monospace; font-size:11px; color:var(--muted); display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
  .dot {{ width:8px; height:8px; border-radius:999px; display:inline-block; }}
  h1 {{ font-size:28px; font-weight:600; letter-spacing:-0.025em; line-height:1.2; margin:10px 0 12px; }}
  h2 {{ font-size:14px; font-weight:600; margin:0 0 14px; }}
  h3 {{ font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); margin:0 0 8px; font-weight:500; }}
  .meta-line {{ display:flex; align-items:center; gap:14px; flex-wrap:wrap; font-size:12.5px; color:var(--muted); margin-bottom:24px; }}
  .bar {{ width:80px; height:6px; background:var(--border); border-radius:999px; overflow:hidden; display:inline-block; vertical-align:middle; }}
  .bar-fill {{ display:block; height:100%; border-radius:999px; }}
  .grid-2x2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:1px; background:var(--border); border:1px solid var(--border); border-radius:8px; overflow:hidden; margin-bottom:28px; }}
  .cell {{ background:var(--surface); padding:20px; }}
  .cell p {{ margin:8px 0 0; font-size:13.5px; color:var(--sec); }}
  .cell ul {{ margin:0; padding-left:16px; font-size:12.5px; color:var(--sec); }}
  .cell li + li {{ margin-top:6px; }}
  .section {{ border-top:1px solid var(--border); padding:28px 0 0; margin-top:28px; }}
  .ledger {{ border:1px solid var(--border); border-radius:8px; background:var(--surface); overflow:hidden; }}
  .ledger-row {{ display:flex; gap:24px; padding:18px 20px; border-bottom:1px solid var(--border); flex-wrap:wrap; }}
  .ledger-row:last-child {{ border-bottom:none; }}
  .ledger-meta {{ width:160px; flex-shrink:0; }}
  .ledger-body {{ flex:1; min-width:240px; }}
  .ledger-body p {{ margin:0 0 10px; font-size:13.5px; color:var(--sec); }}
  .chip-row {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
  .chip {{ display:inline-block; white-space:nowrap; margin:2px 0; background:var(--bg); border:1px solid var(--border); padding:2px 8px; border-radius:4px; font-family:"IBM Plex Mono",ui-monospace,monospace; font-size:11px; color:var(--sec); }}
  .err-chip {{ border-color:rgba(239,68,68,0.4); color:#fca5a5; }}
  .verify {{ margin-left:auto; font-size:11px; }}
  .ok {{ color:#10b981; }}
  .warn-t {{ color:#f59e0b; }}
  .err-t {{ color:#ef4444; }}
  .notice {{ background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:14px 18px; font-size:13px; color:var(--sec); margin-bottom:20px; }}
  .err-notice {{ border-color:rgba(239,68,68,0.4); background:rgba(239,68,68,0.08); }}
  .notice ul {{ margin:6px 0 0; padding-left:18px; }}
  .diff-wrap {{ border:1px solid var(--border); border-radius:6px; background:var(--code); overflow:hidden; margin:16px 0; }}
  .diff-bar {{ display:flex; justify-content:space-between; padding:8px 14px; border-bottom:1px solid var(--border); background:var(--subtle); font-family:"IBM Plex Mono",ui-monospace,monospace; font-size:11px; }}
  .diff-ln {{ display:flex; padding:1px 12px; font-family:"IBM Plex Mono",ui-monospace,monospace; font-size:12px; white-space:pre; overflow-x:auto; }}
  .gutter {{ width:24px; text-align:right; color:var(--muted); margin-right:16px; user-select:none; font-size:10.5px; }}
  .diff-add {{ background:rgba(16,185,129,0.14); color:#6ee7b7; }}
  .diff-del {{ background:rgba(239,68,68,0.14); color:#fca5a5; }}
  .diff-hdr {{ color:var(--muted); }}
  .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:1px; background:var(--border); border:1px solid var(--border); border-radius:6px; overflow:hidden; margin-top:16px; }}
  .grid-3 > div {{ background:var(--surface); padding:16px; }}
  .grid-3 ul {{ margin:0; padding-left:16px; font-size:12.5px; color:var(--sec); }}
  .row-between {{ display:flex; justify-content:space-between; align-items:baseline; gap:12px; flex-wrap:wrap; }}
  .title-sm {{ font-size:15px; font-weight:600; margin:6px 0; }}
  .body-p {{ font-size:13.5px; color:var(--sec); margin:0 0 10px; }}
  .muted {{ color:var(--muted); font-size:11.5px; }}
  .muted-sm {{ color:var(--muted); font-size:11px; }}
  .mono {{ font-family:"IBM Plex Mono",ui-monospace,monospace; }}
  details {{ margin-top:8px; }}
  summary {{ cursor:pointer; padding:10px 14px; background:var(--surface); border:1px solid var(--border); border-radius:6px; font-size:12.5px; }}
  pre {{ background:var(--code); color:var(--sec); padding:14px; border-radius:6px; overflow-x:auto; font-size:11.5px; border:1px solid var(--border); font-family:"IBM Plex Mono",ui-monospace,monospace; }}
  .audit-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:16px; background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:18px; margin-bottom:16px; }}
  .stat-num {{ font-family:"IBM Plex Mono",ui-monospace,monospace; font-size:20px; font-weight:600; margin-top:2px; }}
  .kv {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px 28px; font-size:12px; }}
  .kv > div {{ border-bottom:1px solid var(--border); padding-bottom:8px; }}
  @media print {{ body {{ background:#fff; color:#09090b; }} .cell,.ledger,.notice,.audit-grid,.grid-3>div,summary {{ background:#fff; border-color:#d4d4d8; }} }}
</style>
</head>
<body>
<div class="topbar">
  <div><span class="brand">SentinelRCA</span><span class="pill">Read-only</span></div>
  <div class="mono muted-sm">{_esc(p.incident_id)} · {_esc(p.package_id)}</div>
</div>
<main>
  <div class="kicker">
    <span style="color:{sev_color};font-weight:600"><span class="dot" style="background:{sev_color}"></span> {_esc(p.detection.severity)}</span>
    <span>·</span><span>{_esc(p.incident_id)}</span>
    <span>·</span><span>{_esc(p.detection.failure_class)}</span>
    <span>·</span><span>{_esc("Level 1" if p.outcome_level == "outcome_01" else "Level 2")}</span>
  </div>
  <h1>{_esc(p.title)}</h1>
  <div class="meta-line">
    <span><span class="bar"><span class="bar-fill" style="width:{conf_pct}%;background:{conf_color}"></span></span> &nbsp;<strong class="mono" style="color:var(--text)">{conf_pct}%</strong> {_esc(p.summary.confidence_label)} confidence</span>
    <span>|</span>
    <span class="mono">{_esc(p.status)}</span>
    <span>|</span>
    <span>Run {_esc(p.run_id)} · Human review</span>
  </div>

  {uncertainty_html}
  {inj_html}

  <div class="grid-2x2">
    <div class="cell"><h3>What broke</h3><p>{_esc(p.summary.what_went_wrong)}</p></div>
    <div class="cell"><h3>Where</h3><p>{_esc(p.summary.where_it_happened)}</p></div>
    <div class="cell"><h3>Why</h3><p>{_esc(p.summary.why_it_happened)}</p></div>
    <div class="cell"><h3>Recommended fix</h3><p>{_esc(p.summary.recommended_action)}</p></div>
  </div>

  {detection_details_html}

  <section class="section">
    <h2>Diagnosis &amp; causal chain</h2>
    <div class="ledger">{causal_html}</div>
    {f'<div class="grid-2x2" style="margin-top:14px;margin-bottom:0"><div class="cell"><h3>Confirmed findings</h3><ul>{"".join(f"<li>{_esc(x)}</li>" for x in p.diagnosis.confirmed_findings)}</ul></div><div class="cell"><h3>Open assumptions &amp; gaps</h3><ul>{"".join(f"<li>{_esc(x)}</li>" for x in p.diagnosis.open_assumptions) if p.diagnosis.open_assumptions else "<li>None — all active causal claims corroborated.</li>"}</ul></div></div>' if (p.diagnosis.confirmed_findings or p.diagnosis.open_assumptions) else ""}
    {hypotheses_html}
    {timeline_html}
    {loops_html}
  </section>

  {remediation_html}
  {f'<div class="notice err-notice"><strong class="err-t">Previous approval invalidated</strong><p style="margin:6px 0 0">{_esc(p.human_gate.invalidation_reason)}</p></div>' if p.human_gate.invalidation_reason else ""}
  <p class="body-p">Review: {_esc(p.human_gate.latest_decision.action.replace("_", " ") if p.human_gate.latest_decision else ("invalidated — awaiting re-review" if p.human_gate.invalidated_decision else "pending"))} · Status: <code class="mono">{_esc(p.status)}</code> · Allowed actions: <code class="mono">{_esc(", ".join(p.human_gate.allowed_actions))}</code>{f' · Bound evidence: <code class="mono">{len(p.human_gate.bound_evidence_ids)} item(s)</code>' if p.human_gate.bound_evidence_ids else ""}{f' · Audit hash: <code class="mono">{_esc((p.human_gate.latest_decision.entry_hash or "")[:12])}</code> ({"chain verified" if p.human_gate.chain_valid else "chain mismatch"})' if p.human_gate.latest_decision else ""} · No changes applied.</p>

  <section class="section">
    <h2>Evidence catalog ({len(p.evidence_catalog)} redacted items)</h2>
    {evidence_rows}
  </section>

  <section class="section">
    <h2>Details &amp; audit</h2>
    <div class="audit-grid">
      <div><div class="muted-sm">Secrets / PII masked</div><div class="stat-num">{sec.secrets_redacted_count}</div></div>
      <div><div class="muted-sm">Prompt injections detected &amp; fenced</div><div class="stat-num">{len(sec.prompt_injections_detected)}</div></div>
      <div><div class="muted-sm">Write attempts blocked</div><div class="stat-num">{len(sec.read_only_violations_blocked)}</div></div>
      <div><div class="muted-sm">Trace events</div><div class="stat-num">{trace_count}</div></div>
    </div>
    <div class="kv">
      <div><div class="muted-sm">Playbook</div><div class="mono">{_esc(p.reproducibility.playbook_id)}@{_esc(p.reproducibility.playbook_version)}</div></div>
      <div><div class="muted-sm">Provider / Model</div><div class="mono">{_esc(p.reproducibility.provider)} / {_esc(p.reproducibility.model_name)}</div></div>
      <div><div class="muted-sm">Tokens / Tool calls</div><div class="mono">{p.usage_summary.total_tokens} tokens · {p.usage_summary.tool_calls} tools</div></div>
      <div><div class="muted-sm">Duration</div><div class="mono">{p.usage_summary.wall_clock_seconds}s / {p.usage_summary.wall_clock_budget_seconds}s (CPU {p.usage_summary.cpu_time_seconds}s · RAM {p.usage_summary.peak_memory_mb} MiB)</div></div>
      <div><div class="muted-sm">Temperature / Seed</div><div class="mono">{p.reproducibility.temperature} / {p.reproducibility.seed}</div></div>
      <div><div class="muted-sm">Prompt SHA-256</div><div class="mono">{_esc(p.reproducibility.prompt_bundle_sha256)}</div></div>
    </div>
    {limitations_html}
    <details style="margin-top:20px">
      <summary>Inspect raw ApprovalPackage JSON</summary>
      <pre>{raw_json_esc}</pre>
    </details>
  </section>
</main>
</body>
</html>"""
