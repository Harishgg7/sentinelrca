"""Stage 1: Observe & Detect.

Groups alerts, filters false alarms, classifies failure domain via PlaybookLoader,
justifies severity by SLA/downstream spread, and identifies the first affected component.
"""

from __future__ import annotations

import re
from collections import deque
from datetime import UTC, datetime

from sentinelrca.models.incident import AlertRecord, IncidentBundle, telemetry_time
from sentinelrca.models.package import DetectionSummary, SeverityLevel
from sentinelrca.orchestrator.state import InvestigationState
from sentinelrca.playbooks.loader import PlaybookLoader


def _compute_downstream(bundle: IncidentBundle, start: str) -> list[str]:
    adj: dict[str, list[str]] = {}
    for e in bundle.lineage_edges:
        adj.setdefault(e.source, []).append(e.target)
    seen = {start}
    q: deque[str] = deque([start])
    out: list[str] = []
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in seen:
                seen.add(nxt)
                out.append(nxt)
                q.append(nxt)
    return out


def _compute_ancestors(bundle: IncidentBundle, start: str) -> list[str]:
    rev: dict[str, list[str]] = {}
    for e in bundle.lineage_edges:
        rev.setdefault(e.target, []).append(e.source)
    seen = {start}
    q: deque[str] = deque([start])
    out: list[str] = []
    while q:
        cur = q.popleft()
        for prev in rev.get(cur, []):
            if prev not in seen:
                seen.add(prev)
                out.append(prev)
                q.append(prev)
    return out


def _is_false_alarm(bundle: IncidentBundle) -> tuple[bool, str | None]:
    """Structural false-alarm detector based on recovery, runs, metrics, and SLA.

    Tolerates minor transient log noise (e.g. a single timeout/retry log line)
    when ALL alerts auto-recovered, ALL pipeline runs succeeded, post-window
    metrics returned to baseline, and there is zero SLA or data anomaly.
    """
    if not bundle.alerts:
        return False, None

    all_recovered = all(bool(a.recovered_at) for a in bundle.alerts)
    no_critical_alerts = all(a.severity.lower() not in {"critical", "sev1", "fatal"} for a in bundle.alerts)
    no_failed_runs = all(r.status == "succeeded" for r in bundle.pipeline_runs)
    error_logs = [log for log in bundle.logs if log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}]
    no_sustained_errors = len(error_logs) <= 1 and all(
        "fatal" not in log.level.lower() and "critical" not in log.level.lower() for log in error_logs
    )
    measured = [m for m in bundle.metrics if m.points and (m.threshold_upper is not None or m.threshold_lower is not None)]
    metrics_recovered = bool(measured) and all(
        (m.threshold_upper is None or m.points[-1].value <= m.threshold_upper)
        and (m.threshold_lower is None or m.points[-1].value >= m.threshold_lower)
        for m in measured
    )
    no_sla_breach = all((s.breach_minutes or 0) <= 0 for s in bundle.slas)
    no_data_anomalies = all(
        not s.anomalies
        and all(v < 0.15 for v in s.null_rates.values())
        and (s.duplicate_key_rate is None or s.duplicate_key_rate <= 0.05)
        and (s.schema_before == s.schema_current if s.schema_before and s.schema_current else True)
        for s in bundle.source_data_samples
    )

    if (
        all_recovered
        and no_critical_alerts
        and no_failed_runs
        and no_sustained_errors
        and metrics_recovered
        and no_sla_breach
        and no_data_anomalies
        and bundle.metadata.telemetry_completeness == "complete"
    ):
        noise_note = f" (with {len(error_logs)} isolated transient error log ignored)" if error_logs else ""
        return (
            True,
            f"All alert(s) auto-recovered{noise_note}, post-window metrics returned to baseline, "
            "pipeline runs succeeded, and no SLA was breached.",
        )
    return False, None


def _identify_first_affected(bundle: IncidentBundle, alerted_components: list[str]) -> str:
    """Identify the earliest/upstream-most affected component using topology + timestamps.

    Never relies on hard-coded service names.
    """
    # Collect candidate components that exhibit actual fault evidence
    fault_timestamps: dict[str, str] = {}

    def _record(comp: str, ts: str) -> None:
        if not comp:
            return
        if comp not in fault_timestamps or (ts and ts < fault_timestamps[comp]):
            fault_timestamps[comp] = ts

    for run in bundle.pipeline_runs:
        if run.status in {"failed", "timed_out"}:
            _record(run.component, run.started_at)
    for log in bundle.logs:
        if log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}:
            _record(log.component, log.timestamp)
    for sample in bundle.source_data_samples:
        has_issue = (
            bool(sample.anomalies)
            or (sample.schema_before and sample.schema_current and sample.schema_before != sample.schema_current)
            or any(v > 0.15 for v in sample.null_rates.values())
            or (sample.duplicate_key_rate is not None and sample.duplicate_key_rate > 0.05)
        )
        if has_issue:
            _record(sample.component, sample.sampled_at)
    for ch in bundle.changes:
        changed_at, onset = telemetry_time(ch.timestamp), bundle.failure_onset(ch.component)
        if changed_at is None or (onset is not None and changed_at > onset):
            continue
        if ch.component in fault_timestamps or any(
            ch.component in _compute_ancestors(bundle, ac) for ac in alerted_components
        ):
            _record(ch.component, ch.timestamp)
    for m in bundle.metrics:
        if m.points and (
            (m.threshold_upper is not None and max(p.value for p in m.points) > m.threshold_upper)
            or (m.threshold_lower is not None and min(p.value for p in m.points) < m.threshold_lower)
        ):
            peak = max(m.points, key=lambda p: p.value)
            _record(m.component, peak.timestamp)

    if not fault_timestamps:
        return alerted_components[0] if alerted_components else "unknown_component"

    # Prefer candidates that are upstream ancestors of the alerted component(s)
    upstream_of_alerted: set[str] = set()
    for ac in alerted_components:
        upstream_of_alerted.update(_compute_ancestors(bundle, ac))
    upstream_candidates = [c for c in fault_timestamps if c in upstream_of_alerted]

    if upstream_candidates:
        # Rank by: most downstream fault nodes reachable (topological root), then earliest timestamp
        def _rank(comp: str) -> tuple[int, str]:
            ds = set(_compute_downstream(bundle, comp))
            reachable_faults = len(ds & (set(fault_timestamps) | set(alerted_components)))
            return (-reachable_faults, fault_timestamps[comp])

        upstream_candidates.sort(key=_rank)
        return upstream_candidates[0]

    # Otherwise choose earliest timestamped fault component
    return min(fault_timestamps.items(), key=lambda item: item[1])[0]


def _classify_severity(
    bundle: IncidentBundle,
    *,
    is_false_alarm: bool,
    downstream_impacted: list[str],
    default_hint: str,
    grouped_count: int,
) -> tuple[SeverityLevel, str, str]:
    if is_false_alarm:
        return (
            "INFO",
            "Transient signal recovered with no business or SLA impact.",
            "No SLA breach.",
        )

    max_breach = max((s.breach_minutes or 0.0 for s in bundle.slas), default=0.0)
    crit_services = [s.business_service for s in bundle.slas if s.criticality == "critical"]
    high_services = [s.business_service for s in bundle.slas if s.criticality == "high"]

    if max_breach > 0 and crit_services:
        sev: SeverityLevel = "SEV1"
        sla_text = f"SLA breach of {max_breach:.0f} min affecting critical service(s): {', '.join(crit_services)}."
    elif max_breach > 0 or (crit_services and len(downstream_impacted) >= 2):
        sev = "SEV1" if (max_breach >= 30 or len(downstream_impacted) >= 3) else "SEV2"
        target_list = crit_services or high_services or ["downstream consumers"]
        sla_text = (
            f"SLA breach ({max_breach:.0f} min) impacting {', '.join(target_list)}."
            if max_breach > 0
            else f"Elevated risk to {', '.join(target_list)} ({len(downstream_impacted)} downstream nodes)."
        )
    elif len(downstream_impacted) >= 2:
        sev = "SEV2"
        sla_text = f"No confirmed SLA breach yet; {len(downstream_impacted)} downstream component(s) in blast radius."
    else:
        has_critical_or_high = any(
            a.severity.lower() in {"critical", "sev1", "fatal", "high", "error"} for a in bundle.alerts
        )
        if not downstream_impacted and not has_critical_or_high:
            sev = "SEV3"
        else:
            sev = default_hint if default_hint in {"SEV1", "SEV2", "SEV3", "SEV4", "INFO"} else "SEV3"  # type: ignore[assignment]
        sla_text = "No SLA breach recorded in bundle."

    justification = (
        f"Assigned {sev} based on SLA impact ({'breached' if max_breach > 0 else 'at risk/none'}), "
        f"{len(downstream_impacted)} downstream impacted component(s), and "
        f"{grouped_count} correlated alert(s)."
    )
    return sev, justification, sla_text


def run_observe_detect(state: InvestigationState, playbook_loader: PlaybookLoader) -> None:
    state.emit("observe_detect", "stage_enter", "Starting Stage 1: Observe & Detect")

    # Initial read-only ingestion sweep
    state.registry.call("list_alerts")
    state.registry.call("get_run_metadata")
    state.registry.call("get_lineage_graph")
    state.registry.call("query_logs", min_level="WARN", limit=15)
    state.registry.call("get_change_history")
    state.registry.call("sample_source_data")

    bundle = state.bundle
    # Group related alerts vs noise (info-only auto-recovered pings) and deduplicate repeated alerts
    candidates: list[AlertRecord] = []
    noise: list[str] = []
    for a in bundle.alerts:
        if a.severity.lower() == "info" and a.recovered_at and len(bundle.alerts) > 1:
            noise.append(a.alert_id)
        else:
            candidates.append(a)
    if not candidates and noise:
        candidates = list(bundle.alerts)
        noise = []

    def _alert_sort_key(alert: AlertRecord) -> tuple[int, datetime, str, str]:
        ts = alert.timestamp or ""
        parsed = telemetry_time(ts)
        if parsed is not None:
            return (0, parsed.astimezone(UTC), "", alert.alert_id)
        return (1, datetime.max.replace(tzinfo=UTC), ts, alert.alert_id)

    sorted_candidates = sorted(candidates, key=_alert_sort_key)
    grouped: list[str] = []
    duplicates: list[str] = []
    seen_alert_signatures: set[tuple[str, str, str, str, str, bool]] = set()
    for a in sorted_candidates:
        sig = (
            a.component.strip().lower(),
            a.severity.strip().lower(),
            re.sub(r"\s+", " ", a.title).strip().lower(),
            (a.metric_name or "").strip().lower(),
            re.sub(r"\s+", " ", a.message).strip().lower(),
            bool(a.recovered_at),
        )
        if sig in seen_alert_signatures:
            duplicates.append(a.alert_id)
        else:
            seen_alert_signatures.add(sig)
            grouped.append(a.alert_id)

    grouped_set = set(grouped)
    alerted_components = list(
        dict.fromkeys(a.component for a in sorted_candidates if a.alert_id in grouped_set)
    )
    is_fa, fa_reason = _is_false_alarm(bundle)

    # Match declarative playbook dynamically
    playbook, cls_score, cls_rationale = playbook_loader.match_bundle(bundle)
    state.playbook = playbook

    first_comp = _identify_first_affected(bundle, alerted_components)
    downstream = _compute_downstream(bundle, first_comp)
    severity, sev_just, sla_impact = _classify_severity(
        bundle,
        is_false_alarm=is_fa,
        downstream_impacted=downstream,
        default_hint=playbook.default_severity_hint,
        grouped_count=len(grouped),
    )
    if duplicates:
        sev_just += f" ({len(duplicates)} duplicate alert(s) deduplicated)."

    state.detection = DetectionSummary(
        is_real_incident=not is_fa,
        is_false_alarm=is_fa,
        false_alarm_reason=fa_reason,
        grouped_alert_ids=grouped,
        duplicate_alert_ids=duplicates,
        suppressed_noise_ids=noise,
        failure_class="False Alarm / Transient Signal" if is_fa else playbook.name,
        failure_class_id="false_alarm" if is_fa else playbook.id,
        playbook_used=playbook.id,
        is_fallback_playbook=playbook.is_fallback,
        classification_score=cls_score,
        classification_rationale=cls_rationale,
        severity=severity,
        severity_justification=sev_just,
        sla_impact=sla_impact,
        first_affected_component=first_comp,
        alerted_components=alerted_components,
        downstream_impacted=downstream,
    )

    # Note any obvious telemetry truncation metadata
    if bundle.metadata.telemetry_completeness != "complete":
        state.telemetry_gaps.append(
            f"Bundle declares telemetry_completeness='{bundle.metadata.telemetry_completeness}'."
        )

    state.emit(
        "observe_detect",
        "stage_exit",
        f"Classified as '{state.detection.failure_class}' ({severity}); "
        f"first affected='{first_comp}' (alerted={alerted_components})",
        {
            "playbook": playbook.id,
            "is_fallback": playbook.is_fallback,
            "is_false_alarm": is_fa,
            "severity": severity,
            "grouped_alerts": len(grouped),
            "duplicate_alerts": len(duplicates),
            "suppressed_noise": len(noise),
        },
    )
