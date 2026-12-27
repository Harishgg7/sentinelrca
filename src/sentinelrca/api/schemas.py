"""Request/response DTOs for the SentinelRCA API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from sentinelrca.models.package import HumanAction


class RunRequest(BaseModel):
    bundle_id: str | None = None
    outcome_target: Literal["outcome_01", "outcome_02"] = "outcome_02"
    human_feedback: str | None = None
    simulate_write_trap: bool = False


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
