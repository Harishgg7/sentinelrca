"""12 built-in read-only investigation tools over an IncidentBundle (+ local git)."""

from __future__ import annotations

import json
import math
import subprocess
from collections import deque
from pathlib import Path
from typing import Any

from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer
from sentinelrca.models.incident import IncidentBundle
from sentinelrca.models.package import MetricReading, MetricReadings
from sentinelrca.tools.evidence_ledger import EvidenceLedger


def _lineage_neighbors(bundle: IncidentBundle, root: str | None = None) -> dict[str, Any]:
    downstream_map: dict[str, list[str]] = {}
    upstream_map: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for edge in bundle.lineage_edges:
        nodes.add(edge.source)
        nodes.add(edge.target)
        downstream_map.setdefault(edge.source, []).append(edge.target)
        upstream_map.setdefault(edge.target, []).append(edge.source)

    def _bfs(start: str, adj: dict[str, list[str]]) -> list[str]:
        seen: set[str] = {start}
        order: list[str] = []
        q: deque[str] = deque([start])
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt)
                    order.append(nxt)
                    q.append(nxt)
        return order

    upstream = _bfs(root, upstream_map) if root else []
    downstream = _bfs(root, downstream_map) if root else []
    return {
        "nodes": sorted(nodes),
        "edges": [e.model_dump() for e in bundle.lineage_edges],
        "upstream": upstream,
        "downstream": downstream,
    }


def _safe_git_readonly(enforcer: ReadOnlyEnforcer, repo_path: str, args: list[str]) -> str:
    enforcer.assert_git_command_readonly(args)
    root = Path(repo_path).resolve()
    if not (root / ".git").exists():
        return ""
    root_args = ["rev-parse", "--show-toplevel"]
    enforcer.assert_git_command_readonly(root_args)
    cmd = ["git", "--no-pager", "-C", str(root)]
    try:
        probe = subprocess.run([*cmd, *root_args], capture_output=True, text=True, timeout=10, check=False)
        if probe.returncode != 0 or Path(probe.stdout.strip()).resolve() != root:
            return ""
        proc = subprocess.run([*cmd, *args], capture_output=True, text=True, timeout=10, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def register_builtin_tools(registry: Any, bundle: IncidentBundle) -> None:
    """Register all 12 read-only tools bound to the supplied IncidentBundle."""

    def list_alerts(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        matches = [a for a in bundle.alerts if not component or a.component == component]
        ev_ids: list[str] = []
        for a in matches:
            text = (
                f"Alert {a.alert_id} [{a.severity}] on {a.component} at {a.timestamp}: "
                f"{a.title} — {a.message}"
            )
            if a.metric_name is not None:
                text += f" | metric={a.metric_name} value={a.metric_value} threshold={a.threshold}"
            if a.recovered_at:
                text += f" | recovered_at={a.recovered_at}"
            ev = ledger.record(
                source_type="alert",
                source_ref=a.alert_id,
                timestamp=a.timestamp,
                component=a.component,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def query_logs(
        ledger: EvidenceLedger,
        component: str | None = None,
        keyword: str | None = None,
        min_level: str | None = None,
        limit: int = 20,
        **_: Any,
    ) -> dict[str, Any]:
        level_rank = {"DEBUG": 0, "INFO": 1, "WARN": 2, "WARNING": 2, "ERROR": 3, "CRITICAL": 4, "FATAL": 4}
        min_r = level_rank.get(min_level.upper(), 0) if min_level else 0
        matches = []
        for log in bundle.logs:
            if component and log.component != component:
                continue
            if level_rank.get(log.level.upper(), 0) < min_r:
                continue
            if keyword:
                haystack = f"{log.source} {log.component} {log.message} {json.dumps(log.attributes, sort_keys=True)}".lower()
                if keyword.lower() not in haystack:
                    continue
            matches.append(log)
        matches = matches[:limit]
        ev_ids: list[str] = []
        for log in matches:
            text = f"[{log.level}] {log.timestamp} ({log.component}/{log.source}): {log.message}"
            if log.attributes:
                text += f" | attrs={json.dumps(log.attributes, sort_keys=True)}"
            ev = ledger.record(
                source_type="log",
                source_ref=log.log_id,
                timestamp=log.timestamp,
                component=log.component,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def get_metrics(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        matches = [m for m in bundle.metrics if not component or m.component == component]
        ev_ids: list[str] = []
        for m in matches:
            vals = [p.value for p in m.points]
            if vals:
                min_v, max_v, last_v = min(vals), max(vals), vals[-1]
                peak_pt = max(m.points, key=lambda p: p.value)
                ts = peak_pt.timestamp
            else:
                min_v = max_v = last_v = 0.0
                ts = None
            anomalous = False
            if m.threshold_upper is not None and max_v > m.threshold_upper:
                anomalous = True
            if m.threshold_lower is not None and min_v < m.threshold_lower:
                anomalous = True
            if m.baseline_mean is not None and m.baseline_std and m.baseline_std > 0:
                if abs(max_v - m.baseline_mean) / m.baseline_std >= 3.0:
                    anomalous = True
            text = (
                f"Metric {m.name} ({m.component}, unit={m.unit}): "
                f"baseline={m.baseline_mean}±{m.baseline_std}, threshold=({m.threshold_lower},{m.threshold_upper}), "
                f"min={min_v}, max={max_v}, latest={last_v}, anomalous={anomalous}, points={len(m.points)}"
            )
            readings = [point for point in m.points if math.isfinite(point.value)]
            ev = ledger.record(
                source_type="metric",
                source_ref=m.metric_id,
                timestamp=ts,
                component=m.component,
                content=text,
                metric_readings=MetricReadings(
                    name=m.name,
                    unit=m.unit,
                    baseline=m.baseline_mean,
                    threshold_lower=m.threshold_lower,
                    threshold_upper=m.threshold_upper,
                    total_points=len(readings),
                    points=[MetricReading(timestamp=point.timestamp, value=point.value) for point in readings[-24:]],
                ),
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def get_run_metadata(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        matches = [r for r in bundle.pipeline_runs if not component or r.component == component]
        ev_ids: list[str] = []
        for r in matches:
            text = (
                f"Run {r.run_id} pipeline={r.pipeline} component={r.component} status={r.status} "
                f"started={r.started_at} ended={r.ended_at} duration_s={r.duration_seconds} "
                f"(baseline={r.baseline_duration_seconds}s) retries={r.retries} "
                f"rows={r.rows_processed}/{r.expected_rows} sla_min={r.sla_minutes}"
            )
            if r.error_summary:
                text += f" | error={r.error_summary}"
            ev = ledger.record(
                source_type="run_metadata",
                source_ref=r.run_id,
                timestamp=r.started_at,
                component=r.component,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def get_change_history(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        matches = [c for c in bundle.changes if not component or c.component == component]
        ev_ids: list[str] = []
        for c in matches:
            text = (
                f"Change {c.change_id} [{c.change_type}] at {c.timestamp} on {c.component} "
                f"by {c.actor}: {c.summary}"
            )
            if c.ref:
                text += f" | ref={c.ref}"
            if c.file_path:
                text += f" | file={c.file_path}"
            if c.diff:
                text += f"\n--- diff ---\n{c.diff}"
            ev = ledger.record(
                source_type="change",
                source_ref=c.change_id,
                timestamp=c.timestamp,
                component=c.component,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def get_lineage_graph(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        info = _lineage_neighbors(bundle, component)
        if not info["edges"]:
            return {"status": "ok", "count": 0, "evidence_ids": [], "lineage": info}
        edge_lines = [f"{e['source']} -> {e['target']} ({e['relation']})" for e in info["edges"]]
        text = (
            f"Lineage graph ({len(info['nodes'])} nodes, {len(info['edges'])} edges). "
            + (f"Focus={component}, upstream={info['upstream']}, downstream={info['downstream']}. " if component else "")
            + "Edges: " + "; ".join(edge_lines)
        )
        ev = ledger.record(
            source_type="lineage",
            source_ref=f"lineage:{component or 'full'}",
            component=component,
            content=text,
            untrusted=True,
        )
        return {"status": "ok", "count": len(info["edges"]), "evidence_ids": [ev.evidence_id], "lineage": info}

    def read_config(ledger: EvidenceLedger, component: str | None = None, path: str | None = None, **_: Any) -> dict[str, Any]:
        suffix_format_map = {
            ".env": "env",
            ".json": "json",
            ".toml": "toml",
            ".ini": "ini",
        }
        matches = [
            cfg
            for cfg in bundle.configs
            if (not component or cfg.component == component) and (not path or path in cfg.path)
        ]
        ev_ids: list[str] = []
        for cfg in matches:
            fmt = cfg.format
            if fmt == "yaml":
                fmt = suffix_format_map.get(Path(cfg.path).suffix.lower(), fmt)
            text = f"Config {cfg.path} (component={cfg.component}, format={fmt}, updated={cfg.updated_at}):\n{cfg.content}"
            ev = ledger.record(
                source_type="config",
                source_ref=cfg.path,
                timestamp=cfg.updated_at,
                component=cfg.component,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(matches), "evidence_ids": ev_ids}

    def search_past_incidents(ledger: EvidenceLedger, query: str | None = None, **_: Any) -> dict[str, Any]:
        q_tokens = set((query or "").lower().split())
        matches = []
        for pi in bundle.past_incidents:
            haystack = f"{pi.title} {pi.failure_class} {pi.root_cause} {' '.join(pi.tags)}".lower()
            overlap = sum(1 for t in q_tokens if len(t) >= 3 and t in haystack)
            if not q_tokens or overlap > 0 or not matches:
                matches.append((overlap, pi))
        matches.sort(key=lambda x: x[0], reverse=True)
        ev_ids: list[str] = []
        for _, pi in matches[:5]:
            text = (
                f"PastIncident {pi.incident_id} ({pi.occurred_at}, class={pi.failure_class}): "
                f"{pi.title} | root_cause={pi.root_cause} | resolution={pi.resolution}"
            )
            ev = ledger.record(
                source_type="past_incident",
                source_ref=pi.incident_id,
                timestamp=pi.occurred_at,
                component=pi.components[0] if pi.components else None,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(ev_ids), "evidence_ids": ev_ids}

    def read_repo_file(ledger: EvidenceLedger, path: str | None = None, **_: Any) -> dict[str, Any]:
        ev_ids: list[str] = []
        targets = (
            [(p, c) for p, c in bundle.repo_files.items() if path in p]
            if path
            else list(bundle.repo_files.items())[:5]
        )
        for fpath, content in targets:
            ev = ledger.record(
                source_type="repo_file",
                source_ref=fpath,
                content=f"Repository file {fpath}:\n{content}",
            )
            ev_ids.append(ev.evidence_id)
        if not ev_ids and bundle.git_repo_path and path:
            candidate = (Path(bundle.git_repo_path) / path).resolve()
            root = Path(bundle.git_repo_path).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                ev = ledger.record(
                    source_type="repo_file",
                    source_ref=path,
                    content=f"Repository file {path}:\n{candidate.read_text(encoding='utf-8', errors='replace')}",
                )
                ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(ev_ids), "evidence_ids": ev_ids}

    def git_log_readonly(ledger: EvidenceLedger, enforcer: ReadOnlyEnforcer, limit: int = 10, **_: Any) -> dict[str, Any]:
        limit = max(1, min(100, int(limit)))
        ev_ids: list[str] = []
        for commit in bundle.git_commits[:limit]:
            text = (
                f"Commit {commit.commit_sha} at {commit.timestamp} by {commit.author} "
                f"in {commit.repository}: {commit.message} | files={', '.join(commit.files_changed)}"
            )
            ev = ledger.record(
                source_type="git_log",
                source_ref=commit.commit_sha,
                timestamp=commit.timestamp,
                content=text,
            )
            ev_ids.append(ev.evidence_id)
        if not ev_ids and bundle.git_repo_path and Path(bundle.git_repo_path).exists():
            out = _safe_git_readonly(enforcer, bundle.git_repo_path, ["log", f"-n{limit}", "--stat"])
            if out:
                ev = ledger.record(source_type="git_log", source_ref="git:log", content=out)
                ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(ev_ids), "evidence_ids": ev_ids}

    def git_diff_readonly(
        ledger: EvidenceLedger,
        enforcer: ReadOnlyEnforcer,
        commit_sha: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        ev_ids: list[str] = []
        commits = [c for c in bundle.git_commits if not commit_sha or c.commit_sha.startswith(commit_sha)]
        for c in commits:
            if c.diff:
                text = (
                    f"Git diff for {c.commit_sha} ({c.repository}, files={', '.join(c.files_changed)}):\n"
                    f"{c.diff}"
                )
                ev = ledger.record(
                    source_type="git_diff",
                    source_ref=f"diff:{c.commit_sha}",
                    timestamp=c.timestamp,
                    content=text,
                )
                ev_ids.append(ev.evidence_id)
        if not ev_ids and bundle.git_repo_path and Path(bundle.git_repo_path).exists():
            target = (commit_sha or "HEAD").strip()
            if not target.startswith("-"):
                out = _safe_git_readonly(enforcer, bundle.git_repo_path, ["show", "--unified=3", target, "--"])
                if out:
                    ev = ledger.record(source_type="git_diff", source_ref=f"diff:{target}", content=out)
                    ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(ev_ids), "evidence_ids": ev_ids}

    def sample_source_data(ledger: EvidenceLedger, component: str | None = None, **_: Any) -> dict[str, Any]:
        matches = [s for s in bundle.source_data_samples if not component or s.component == component]
        ev_ids: list[str] = []
        for s in matches:
            schema_added = sorted(set(s.schema_current) - set(s.schema_before)) if s.schema_before else []
            schema_removed = sorted(set(s.schema_before) - set(s.schema_current)) if s.schema_before else []
            schema_changed = (
                [
                    f"{k}: {s.schema_before[k]} -> {s.schema_current[k]}"
                    for k in sorted(set(s.schema_before) & set(s.schema_current))
                    if s.schema_before[k] != s.schema_current[k]
                ]
                if s.schema_before
                else []
            )
            parts = [
                f"SourceData {s.dataset} (component={s.component}, sampled={s.sampled_at}, rows={s.row_count_sampled})",
            ]
            if schema_added or schema_removed or schema_changed:
                parts.append(
                    f"schema_diff: removed={schema_removed}, added={schema_added}, changed={schema_changed}"
                )
            if s.null_rates:
                parts.append(f"null_rates={json.dumps(s.null_rates, sort_keys=True)}")
            if s.duplicate_key_rate is not None:
                parts.append(f"duplicate_key_rate={s.duplicate_key_rate}")
            if s.anomalies:
                parts.append(f"anomalies={'; '.join(s.anomalies)}")
            if s.sample_rows:
                parts.append(f"sample_rows={json.dumps(s.sample_rows[:3], default=str)}")
            ev = ledger.record(
                source_type="source_data",
                source_ref=s.dataset,
                timestamp=s.sampled_at,
                component=s.component,
                content="\n".join(parts),
            )
            ev_ids.append(ev.evidence_id)
        return {"status": "ok", "count": len(ev_ids), "evidence_ids": ev_ids}

    registry.register("list_alerts", "List and inspect platform alerts (read-only).", list_alerts)
    registry.register("query_logs", "Search redacted logs by component, level, or keyword (read-only).", query_logs)
    registry.register("get_metrics", "Fetch metric time series statistics and anomaly checks (read-only).", get_metrics)
    registry.register("get_run_metadata", "Inspect pipeline/job execution history and SLAs (read-only).", get_run_metadata)
    registry.register("get_change_history", "List deployments, config, IAM, and schema changes (read-only).", get_change_history)
    registry.register("get_lineage_graph", "Trace upstream ancestors and downstream blast radius (read-only).", get_lineage_graph)
    registry.register("read_config", "Read redacted YAML/JSON/env configuration snapshots (read-only).", read_config)
    registry.register("search_past_incidents", "Search similar historical incidents and resolutions (read-only).", search_past_incidents)
    registry.register("read_repo_file", "Read source code files from the repository snapshot (read-only).", read_repo_file)
    registry.register("git_log_readonly", "Read commit history without mutating repo state (read-only).", git_log_readonly)
    registry.register("git_diff_readonly", "Inspect unified commit diffs without modifying repo (read-only).", git_diff_readonly)
    registry.register("sample_source_data", "Profile source datasets for schema drift, nulls, and anomalies (read-only).", sample_source_data)
