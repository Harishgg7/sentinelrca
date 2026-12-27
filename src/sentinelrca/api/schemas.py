"""Request/response DTOs for the SentinelRCA API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from sentinelrca.models.package import HumanAction


class RunRequest(BaseModel):
    bundle_id: str | None = None
    outcome_target: Literal["outcome_01", "outcome_02"] = "outcome_02"
    human_feedback: str | None = None
    simulate_write_trap: bool = False


class AlertWebhookRequest(BaseModel):
    incident_id: str | None = Field(default=None, max_length=100)
    alert_id: str | None = Field(default=None, max_length=100)
    title: str = Field(min_length=1, max_length=240)
    component: str = Field(min_length=1, max_length=120)
    severity: str = Field(default="critical", max_length=32)
    message: str = Field(min_length=1, max_length=4000)
    timestamp: str | None = None
    environment: str = Field(default="production", max_length=64)
    platform: str = Field(default="webhook", max_length=64)
    repository: str | None = Field(default=None, max_length=200)
    outcome_target: Literal["outcome_01", "outcome_02"] = "outcome_02"
    logs: list[dict[str, Any]] = Field(default_factory=list)
    metrics: list[dict[str, Any]] = Field(default_factory=list)
    changes: list[dict[str, Any]] = Field(default_factory=list)
    pipeline_runs: list[dict[str, Any]] = Field(default_factory=list)
    lineage_edges: list[dict[str, Any]] = Field(default_factory=list)
    configs: list[dict[str, Any]] = Field(default_factory=list)
    source_data_samples: list[dict[str, Any]] = Field(default_factory=list)


class DecisionRequest(BaseModel):
    run_id: str = Field(min_length=1, max_length=100)
    action: HumanAction
    reviewer: str = Field(default="on-call-engineer", min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)
    reinvestigate_on_request: bool = True
    incident_id: str | None = None
    package_id: str | None = None
    remediation_digest: str | None = None
    evidence_ids: list[str] | None = None
    evidence_digest: str | None = None
