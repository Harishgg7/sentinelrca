"""Canonical IncidentBundle input schema models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


def telemetry_time(value: str) -> datetime | None:
    """Compare telemetry timestamps across offsets, with UTC as the default."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


class IncidentMetadata(BaseModel):
    bundle_version: str = "1.0"
    title: str
    environment: str = "production"
    platform: str = "data-platform"
    triggered_at: str
    window_start: str | None = None
    window_end: str | None = None
    repository: str | None = None
    tags: list[str] = Field(default_factory=list)
    notes: str | None = None
    # Optional metadata indicating intentionally truncated telemetry (never used as an answer key)
    telemetry_completeness: str = "complete"


class AlertRecord(BaseModel):
    alert_id: str
    timestamp: str
    component: str
    severity: str = "warning"
    title: str
    message: str
    metric_name: str | None = None
    metric_value: float | None = None
    threshold: float | None = None
    recovered_at: str | None = None
    tags: dict[str, Any] = Field(default_factory=dict)


class LogRecord(BaseModel):
    log_id: str
    timestamp: str
    component: str
    level: str = "INFO"
    message: str
    source: str = "application"
    attributes: dict[str, Any] = Field(default_factory=dict)


class MetricPoint(BaseModel):
    timestamp: str
    value: float


class MetricSeries(BaseModel):
    metric_id: str
    component: str
    name: str
    unit: str = ""
    baseline_mean: float | None = None
    baseline_std: float | None = None
    threshold_upper: float | None = None
    threshold_lower: float | None = None
    points: list[MetricPoint] = Field(default_factory=list)


class PipelineRunRecord(BaseModel):
    run_id: str
    pipeline: str
    component: str
    status: str  # succeeded | failed | running | timed_out | skipped
    started_at: str
    ended_at: str | None = None
    duration_seconds: float | None = None
    baseline_duration_seconds: float | None = None
    retries: int = 0
    rows_processed: int | None = None
    expected_rows: int | None = None
    error_summary: str | None = None
    sla_minutes: int | None = None


class ChangeRecord(BaseModel):
    change_id: str
    timestamp: str
    component: str
    change_type: str  # code_deploy | config_change | schema_migration | iam_change | infra_change | dependency_update
    actor: str = "ci-bot"
    summary: str
    ref: str | None = None
    diff: str | None = None
    repository: str | None = None
    file_path: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ConfigSnapshot(BaseModel):
    path: str
    component: str
    content: str
    format: str = "yaml"
    updated_at: str | None = None


class LineageEdge(BaseModel):
    source: str
    target: str
    relation: str = "feeds"


class GitCommitRecord(BaseModel):
    commit_sha: str
    timestamp: str
    author: str
    message: str
    repository: str = "data-platform-repo"
    files_changed: list[str] = Field(default_factory=list)
    diff: str = ""


class SourceDataSample(BaseModel):
    dataset: str
    component: str
    sampled_at: str
    schema_before: dict[str, str] = Field(default_factory=dict)
    schema_current: dict[str, str] = Field(default_factory=dict)
    row_count_sampled: int = 0
    null_rates: dict[str, float] = Field(default_factory=dict)
    duplicate_key_rate: float | None = None
    sample_rows: list[dict[str, Any]] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)


class PastIncidentRecord(BaseModel):
    incident_id: str
    occurred_at: str
    title: str
    failure_class: str
    root_cause: str
    resolution: str
    components: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class TicketRecord(BaseModel):
    ticket_id: str
    created_at: str
    author: str
    title: str
    body: str
    component: str | None = None


class SLADefinition(BaseModel):
    sla_id: str
    component: str
    business_service: str
    criticality: str = "high"  # critical | high | medium | low
    freshness_target_minutes: int | None = None
    availability_target_pct: float | None = None
    breach_minutes: float | None = None


class IncidentBundle(BaseModel):
    """Canonical representation of an incident ingested from any adapter."""

    bundle_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")
    metadata: IncidentMetadata
    alerts: list[AlertRecord] = Field(default_factory=list)
    logs: list[LogRecord] = Field(default_factory=list)
    metrics: list[MetricSeries] = Field(default_factory=list)
    pipeline_runs: list[PipelineRunRecord] = Field(default_factory=list)
    changes: list[ChangeRecord] = Field(default_factory=list)
    configs: list[ConfigSnapshot] = Field(default_factory=list)
    lineage_edges: list[LineageEdge] = Field(default_factory=list)
    repo_files: dict[str, str] = Field(default_factory=dict)
    git_commits: list[GitCommitRecord] = Field(default_factory=list)
    git_repo_path: str | None = None
    source_data_samples: list[SourceDataSample] = Field(default_factory=list)
    past_incidents: list[PastIncidentRecord] = Field(default_factory=list)
    tickets: list[TicketRecord] = Field(default_factory=list)
    slas: list[SLADefinition] = Field(default_factory=list)

    def failure_onset(self, component: str) -> datetime | None:
        local_times = [
            run.started_at for run in self.pipeline_runs
            if run.component == component and run.status in {"failed", "timed_out"}
        ] + [
            log.timestamp for log in self.logs
            if log.component == component and log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}
        ]
        local = min((time for value in local_times if (time := telemetry_time(value))), default=None)
        alert = min((time for item in self.alerts if (time := telemetry_time(item.timestamp))), default=None)
        return min((time for time in (local, alert) if time is not None), default=None)
