"""Evaluate hypotheses against typed observations with retrievable citations."""

from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime
from pathlib import PurePosixPath

from sentinelrca.llm.offline_analyzer import matching_lowered_limits
from sentinelrca.models.incident import PipelineRunRecord, telemetry_time
from sentinelrca.models.playbook import EvidenceCheck
from sentinelrca.orchestrator.state import InvestigationState


def _healthy(run: PipelineRunRecord) -> bool:
    return (
        run.status == "succeeded"
        and (run.duration_seconds is None or run.baseline_duration_seconds is None
             or run.duration_seconds <= run.baseline_duration_seconds)
        and (run.expected_rows is None or run.rows_processed is not None and run.rows_processed >= run.expected_rows)
    )


def hypothesis_checks(
    state: InvestigationState, metric_names: tuple[str, ...],
) -> dict[EvidenceCheck, list[str]]:
    """Only observations with a matching, unflagged ledger record can vote."""
    assert state.detection is not None
    bundle = state.bundle
    first = state.detection.first_affected_component
    evidence = {(ev.source_type, ev.source_ref, ev.component): ev
                for ev in state.ledger.items if not ev.injection_flagged}
    onset = bundle.failure_onset(first) or telemetry_time(bundle.metadata.triggered_at)
    start = telemetry_time(bundle.metadata.window_start) if bundle.metadata.window_start else None
    end = telemetry_time(bundle.metadata.window_end or bundle.metadata.triggered_at)
    facts: dict[EvidenceCheck, list[str]] = defaultdict(list)

    def in_window(when: datetime | None) -> bool:
        return when is not None and (start is None or when >= start) and (end is None or when <= end)

    # Use the nearest run at or before the fault per component. Older healthy runs
    # cannot contradict a newer failed run, and a skipped downstream job cannot
    # confirm an upstream stall.
    lineage = evidence.get(("lineage", f"lineage:{first}", first)) or evidence.get(("lineage", "lineage:full", None))
    upstream = {edge.source for edge in bundle.lineage_edges if edge.target == first} if lineage else set()
    runs: dict[str, tuple[datetime, PipelineRunRecord, str]] = {}
    for run in bundle.pipeline_runs:
        item = evidence.get(("run_metadata", run.run_id, run.component))
        when = telemetry_time(run.started_at)
        if not item or when is None or not in_window(when) or (onset and when > onset):
            continue
        previous = runs.get(run.component)
        if previous is None or when > previous[0]:
            runs[run.component] = (when, run, item.evidence_id)
    if first in runs:
        _, run, citation = runs[first]
        if run.status in {"failed", "timed_out"}:
            facts["run_failed"].append(citation)
        elif _healthy(run) and run.duration_seconds is not None and run.baseline_duration_seconds is not None:
            finished = telemetry_time(run.ended_at) if run.ended_at else None
            if in_window(finished):
                facts["run_healthy"].append(citation)
    if lineage and onset and upstream:
        timely: list[str] = []
        late: list[str] = []
        for component in sorted(upstream & runs.keys()):
            _, run, citation = runs[component]
            finished = telemetry_time(run.ended_at) if run.ended_at else None
            if (run.status in {"failed", "timed_out", "skipped"}
                or (finished is not None and finished > onset)
                or (run.rows_processed is not None and run.expected_rows is not None
                    and run.rows_processed < run.expected_rows)):
                late.append(citation)
            elif (finished is not None and finished <= onset and _healthy(run)
                  and run.rows_processed is not None and run.rows_processed > 0):
                timely.append(citation)
        if late:
            facts["upstream_late"] = [*late, lineage.evidence_id]
        if len(timely) == len(upstream):
            facts["upstream_on_time"] = [*timely, lineage.evidence_id]

    breached: list[str] = []
    normal: list[str] = []
    for metric in bundle.metrics:
        if metric.component != first or (metric_names and not any(
            name in metric.name.lower() for name in metric_names
        )):
            continue
        item = evidence.get(("metric", metric.metric_id, first))
        has_baseline = metric.baseline_mean is not None and metric.baseline_std is not None and metric.baseline_std > 0
        if not item or not (has_baseline or metric.threshold_lower is not None or metric.threshold_upper is not None):
            continue
        # Evaluate the samples actually retained on the cited record.
        values = [point.value for point in item.metric_readings.points
                  if math.isfinite(point.value) and in_window(telemetry_time(point.timestamp))] if item.metric_readings else []
        if not values:
            continue
        abnormal = any(
            (metric.threshold_upper is not None and value > metric.threshold_upper)
            or (metric.threshold_lower is not None and value < metric.threshold_lower)
            or (has_baseline and abs(value - metric.baseline_mean) >= 3 * metric.baseline_std)
            for value in values
        )
        if abnormal:
            breached.append(item.evidence_id)
        elif len(values) >= 2:
            normal.append(item.evidence_id)
    facts["metric_breach"] = breached
    facts["metric_normal"] = [] if breached else normal

    errors = [
        item for log in bundle.logs
        if log.component == first and log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}
        and in_window(telemetry_time(log.timestamp))
        and (item := evidence.get(("log", log.log_id, first)))
    ]
    downstream: set[str] = set()
    frontier = [first]
    seen_nodes = {first}
    while frontier:
        cur = frontier.pop()
        for edge in bundle.lineage_edges:
            if edge.source == cur and edge.target not in seen_nodes:
                seen_nodes.add(edge.target)
                downstream.add(edge.target)
                frontier.append(edge.target)
    downstream_errors = errors or [
        item for log in bundle.logs
        if log.component in downstream and log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}
        and in_window(telemetry_time(log.timestamp))
        and (item := evidence.get(("log", log.log_id, log.component)))
    ]
    resource_sources = list(errors)
    if first in runs:
        _, run, run_citation = runs[first]
        if run.status in {"failed", "timed_out"} and run.error_summary:
            if run_item := evidence.get(("run_metadata", run.run_id, first)):
                resource_sources.append(run_item)
    for check, pattern in (
        ("http_rate_limit", r"\b(?:HTTP(?: status)?[ :=]+429|status(?:_code)?[\" :=]+429|Too Many Requests)\b"),
        ("http_server_error", r"\b(?:HTTP(?: status)?[ :=]+5[0-9]{2}|status(?:_code)?[\" :=]+5[0-9]{2})\b"),
        (
            "credential_expired",
            r"\b(?:expired\s+(?:[a-z0-9_/-]+\s+){0,2}(?:token|certificate|cert|credential|secret|api[_ -]?key)|"
            r"(?:token|certificate|cert|credential|secret|api[_ -]?key)s?(?:\s+[a-z0-9_/-]+){0,2}(?:\s+has|\s+have)?\s+expired|"
            r"certificate_expired|cert(?:ificate)?[_ -]?expired|x509:\s*certificate\s+has\s+expired|"
            r"ssl(?:v3)?_alert_certificate_expired)\b",
        ),
        ("missing_config_key", r"\b(?:missing|invalid|unknown) (?:configuration|config) (?:key|setting)\b"),
    ):
        facts[check] = [item.evidence_id for item in errors if re.search(pattern, item.content, re.I)]
    facts["resource_exhaustion"] = list(dict.fromkeys(
        item.evidence_id for item in resource_sources
        if re.search(
            r"\b(?:disk\s+(?:is\s+)?full|no\s+space\s+left(?:\s+on\s+device)?|enospc|"
            r"filesystem\s+full|out\s+of\s+disk(?:\s+space)?|inode(?:s)?\s+(?:exhausted|full)|"
            r"oomkilled|out\s+of\s+memory|cannot\s+allocate\s+memory|memoryerror|outofmemoryerror|"
            r"quota\s+exceeded|resourceexhausted|resource_exhausted|disk\s+quota\s+exceeded|"
            r"(?:connection|worker|thread)\s+pool\s+(?:exhausted|full|timeout|starved)|"
            r"too\s+many\s+(?:clients|connections|open\s+files)|emfile|enfile|"
            r"file\s+(?:descriptor|handle)s?\s+(?:limit|exhausted|exceeded))\b",
            item.content,
            re.I,
        )
    ))
    denial = [item.evidence_id for item in downstream_errors
              if re.search(r"\b(?:401|403|permission denied|access denied|unauthorized|forbidden)\b", item.content, re.I)]
    network_failure = [item.evidence_id for item in downstream_errors
                       if re.search(
                           r"\b(?:connection[\s_-]?refused|connection[\s_-]?timed[\s_-]?out|econnrefused|etimedout|"
                           r"enetunreach|ehostunreach|network[\s_-]?unreachable|host[\s_-]?unreachable|"
                           r"dns(?:[\s_-]?lookup|[\s_-]?resolution)?(?:[\s_-]?failed|[\s_-]?error)?|"
                           r"nxdomain|servfail|eai_noname|eai_again|enotfound|getaddrinfo|"
                           r"could\s+not\s+(?:resolve|translate)\s+host(?:name)?|failed\s+to\s+resolve|"
                           r"unknown\s+host|no\s+such\s+host|name\s+or\s+service\s+not\s+known|"
                           r"temporary\s+failure\s+in\s+name\s+resolution)\b",
                           item.content,
                           re.I,
                       )]

    for change in bundle.changes:
        item = evidence.get(("change", change.change_id, first))
        when = telemetry_time(change.timestamp)
        if not item or change.component != first or not in_window(when) or not onset:
            continue
        if when >= onset:
            if when > onset:
                facts["change_after_fault"].append(item.evidence_id)
            continue
        facts["change_before_fault"].append(item.evidence_id)
        if change.change_type == "iam_change" and denial:
            facts["iam_change_and_denial"].extend([item.evidence_id, *denial])
        if change.change_type in {"infra_change", "config_change", "code_deploy"} and network_failure:
            if re.search(
                r"\b(?:dns|host(?:name)?|endpoint|cname|route53|nameserver|resolver|"
                r"upstream[\s_-]?(?:url|host|addr)|firewall|vpc|subnet|cidr|"
                r"egress|ingress|network(?:\s+policy)?|security[\s_-]?group)\b",
                item.content,
                re.I,
            ):
                facts["network_change_and_failure"].extend([item.evidence_id, *network_failure])
        if change.change_type in {"dependency_update", "code_deploy"} and change.file_path:
            if change.change_type == "dependency_update" or re.search(
                r"(?:^|/)(?:requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|package(?:-lock)?\.json|go\.mod)$",
                change.file_path,
            ):
                facts["dependency_change"].append(item.evidence_id)
            if change.change_type == "code_deploy" and change.diff:
                matching_errors = [err.evidence_id for err in errors if change.file_path in err.content]
                if matching_errors:
                    facts["code_change_at_fault"].extend([item.evidence_id, *matching_errors])
        config = evidence.get(("config", change.file_path, first)) if change.file_path else None
        if config and change.change_type in {"config_change", "infra_change"}:
            settings = {line[1:].strip() for line in item.content.splitlines()
                        if re.match(r"^\+\s*[\w.-]+\s*[:=]\s*\S", line)}
            if settings.intersection(line.strip() for line in config.content.splitlines()[1:]):
                facts["config_matches_change"].extend([item.evidence_id, config.evidence_id])
        if change.diff and change.change_type in {"config_change", "infra_change", "code_deploy"}:
            matched_err_evs = [
                src_ev.evidence_id
                for src_ev in (resource_sources or downstream_errors)
                if matching_lowered_limits(change.diff, src_ev.content)
            ]
            if matched_err_evs:
                facts["config_matches_change"].extend([item.evidence_id, *matched_err_evs])
    if facts["change_before_fault"]:
        facts["change_after_fault"].clear()

    if not facts["config_matches_change"] and resource_sources:
        for commit in bundle.git_commits:
            when = telemetry_time(commit.timestamp)
            item = evidence.get(("git_diff", f"diff:{commit.commit_sha}", None))
            if not item or not commit.diff or when is None or not in_window(when) or (onset and when >= onset):
                continue
            matched_err_evs = [
                src_ev.evidence_id
                for src_ev in resource_sources
                if matching_lowered_limits(commit.diff, src_ev.content)
            ]
            if matched_err_evs:
                facts["config_matches_change"].extend([item.evidence_id, *matched_err_evs])
                break
        if not facts["config_matches_change"] and bundle.git_repo_path:
            for item in state.ledger.items:
                if item.injection_flagged or item.source_type != "git_diff":
                    continue
                matched_err_evs = [
                    src_ev.evidence_id
                    for src_ev in resource_sources
                    if matching_lowered_limits(item.content, src_ev.content)
                ]
                if matched_err_evs:
                    facts["config_matches_change"].extend([item.evidence_id, *matched_err_evs])
                    break

    if not facts["code_change_at_fault"] and errors:
        for commit in bundle.git_commits:
            when = telemetry_time(commit.timestamp)
            item = evidence.get(("git_diff", f"diff:{commit.commit_sha}", None))
            if not item or when is None or not in_window(when) or (onset and when >= onset):
                continue
            matching_errors = [
                err.evidence_id
                for err in errors
                if any(path in err.content for path in commit.files_changed)
            ]
            if matching_errors:
                facts["code_change_at_fault"].extend([item.evidence_id, *matching_errors])
                break
        if not facts["code_change_at_fault"] and bundle.git_repo_path:
            for item in state.ledger.items:
                if item.injection_flagged or item.source_type != "git_diff":
                    continue
                touched = [
                    m.group(1).strip()
                    for line in item.content.splitlines()
                    if (m := re.match(r"^\+\+\+\s+b/(.+)$", line.strip())) and m.group(1) != "/dev/null"
                ]
                matching_errors = [
                    err.evidence_id
                    for err in errors
                    if any(path in err.content for path in touched)
                ]
                if matching_errors:
                    facts["code_change_at_fault"].extend([item.evidence_id, *matching_errors])
                    break

    divide_errors = [item.evidence_id for item in errors if re.search(r"\bdivision by zero\b", item.content, re.I)]
    if divide_errors and onset:
        for commit in bundle.git_commits:
            when = telemetry_time(commit.timestamp)
            item = evidence.get(("git_diff", f"diff:{commit.commit_sha}", None))
            if not item or when is None or not in_window(when) or when >= onset or len(commit.files_changed) != 1:
                continue
            sql_file = PurePosixPath(commit.files_changed[0])
            if sql_file.suffix.lower() != ".sql" or not any(
                sql_file.stem.lower() in err.content.lower() for err in errors
            ):
                continue
            removed_guards = {
                match.lower() for match in re.findall(
                    r"(?im)^-(?!-).*?/\s*nullif\s*\(\s*([\w.]+)\s*,\s*0\s*\)", item.content
                )
            }
            bare_denominators = {
                match.lower() for match in re.findall(r"(?im)^\+(?!\+).*?/\s*([\w.]+)\b(?![\w.(])", item.content)
            }
            if removed_guards & bare_denominators:
                facts["sql_guard_removed"].extend([item.evidence_id, *divide_errors])
    for sample in bundle.source_data_samples:
        item = evidence.get(("source_data", sample.dataset, sample.component))
        if not item or item.timestamp != sample.sampled_at or not in_window(telemetry_time(sample.sampled_at)):
            continue
        if sample.component != first and sample.component not in upstream:
            continue
        anomalous = bool(sample.anomalies)
        anomalous |= sample.duplicate_key_rate is not None and sample.duplicate_key_rate > 0
        if sample.component in upstream and anomalous:
            facts["upstream_profile_anomaly"].append(item.evidence_id)
        if sample.component == first:
            if sample.schema_before and sample.schema_current:
                if any(sample.schema_current.get(key) != value for key, value in sample.schema_before.items()):
                    facts["schema_break"].append(item.evidence_id)
                elif sample.schema_before == sample.schema_current:
                    facts["schema_unchanged"].append(item.evidence_id)
            if anomalous:
                facts["profile_anomaly"].append(item.evidence_id)
            elif (sample.row_count_sampled > 0 and sample.null_rates
                  and all(rate == 0 for rate in sample.null_rates.values()) and sample.duplicate_key_rate == 0):
                facts["profile_clean"].append(item.evidence_id)
        if divide_errors and any(
            value == 0 and not isinstance(value, bool)
            and any(re.search(r"/\s*(?:\w+\.)?" + re.escape(column) + r"\b", err.content, re.I) for err in errors)
            for row in sample.sample_rows[:3] for column, value in row.items()
        ):
            facts["sql_edge_input"].extend([item.evidence_id, *divide_errors])
    return facts
