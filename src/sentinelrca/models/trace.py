"""Reasoning trace, hypothesis tracking, and recorded feedback loop models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class HypothesisRecord(BaseModel):
    hypothesis_id: str
    statement: str
    origin_playbook: str
    status: Literal["open", "confirmed", "rejected", "inconclusive"] = "open"
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    refuting_evidence_ids: list[str] = Field(default_factory=list)
    rationale: str = ""
    opened_in_iteration: int = 0
    closed_in_iteration: int | None = None


class LoopRecord(BaseModel):
    loop_id: str
    iteration: int
    from_stage: str
    to_stage: str
    trigger: str  # thin_evidence | low_confidence | unverified_claims | human_requested_more_investigation
    reason: str
    targeted_missing_evidence: list[str] = Field(default_factory=list)
    timestamp: str


class ConfidenceCheckpoint(BaseModel):
    iteration: int
    confidence: float = Field(ge=0.0, le=1.0)
    raw_confidence: float = Field(ge=0.0, le=1.0)
    delta: float = 0.0
    is_uncertain: bool = False
    evidence_count: int = 0
    new_evidence_ids: list[str] = Field(default_factory=list)
    note: str = ""


class TraceEvent(BaseModel):
    event_id: str
    timestamp: str
    stage: str
    iteration: int = 0
    event_type: Literal[
        "stage_enter",
        "stage_exit",
        "tool_selected",
        "tool_call",
        "tool_blocked",
        "evidence_recorded",
        "hypothesis_opened",
        "hypothesis_updated",
        "loop_recorded",
        "llm_call",
        "security_flag",
        "verification_check",
        "budget_warning",
        "human_gate",
    ]
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class ReasoningTrace(BaseModel):
    incident_id: str
    run_id: str
    outcome_level: str
    started_at: str
    completed_at: str
    events: list[TraceEvent] = Field(default_factory=list)
    hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    loops: list[LoopRecord] = Field(default_factory=list)
    confidence_history: list[ConfidenceCheckpoint] = Field(default_factory=list)
