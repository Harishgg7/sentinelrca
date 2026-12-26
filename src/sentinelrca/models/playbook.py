"""Declarative YAML playbook models for the extensible investigation framework."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

EvidenceCheck = Literal[
    "run_failed", "run_healthy", "upstream_late", "upstream_on_time",
    "metric_breach", "metric_normal", "config_matches_change", "change_before_fault",
    "change_after_fault", "code_change_at_fault", "dependency_change", "schema_break",
    "schema_unchanged", "profile_anomaly", "profile_clean", "upstream_profile_anomaly",
    "http_rate_limit", "http_server_error", "iam_change_and_denial", "credential_expired",
    "network_change_and_failure", "sql_edge_input", "sql_guard_removed", "missing_config_key",
    "resource_exhaustion",
]


class HypothesisTemplate(BaseModel):
    id: str
    statement: str
    primary_sources: list[str] = Field(default_factory=list)
    confirm_checks: list[EvidenceCheck] = Field(default_factory=list)
    refute_checks: list[EvidenceCheck] = Field(default_factory=list)
    metric_name_contains: list[str] = Field(default_factory=list)


class CorrelationCheck(BaseModel):
    id: str
    description: str
    sources: list[str] = Field(default_factory=list)


class EvidenceRequirement(BaseModel):
    min_evidence_items: int = 3
    min_distinct_sources: int = 2
    critical_sources: list[str] = Field(default_factory=list)


class RemediationPattern(BaseModel):
    fix_type: str  # code_change | config_change | infra_change | permission_change | data_correction | wait_and_monitor | escalate
    title: str
    description: str
    risks: list[str] = Field(default_factory=list)
    validation_steps: list[str] = Field(default_factory=list)
    rollback_steps: list[str] = Field(default_factory=list)


class Playbook(BaseModel):
    """Reusable investigation template for one failure class."""

    id: str
    class_number: int | None = None
    name: str
    version: str = "1.0.0"
    is_fallback: bool = False
    description: str
    domain_keywords: list[str] = Field(default_factory=list)
    signal_indicators: list[str] = Field(default_factory=list)
    default_severity_hint: str = "SEV2"
    confidence_cap: float = Field(default=0.96, ge=0.1, le=1.0)
    recommended_tool_sequence: list[str] = Field(default_factory=list)
    hypothesis_templates: list[HypothesisTemplate] = Field(default_factory=list)
    correlation_checks: list[CorrelationCheck] = Field(default_factory=list)
    evidence_requirements: EvidenceRequirement = Field(default_factory=EvidenceRequirement)
    remediation_patterns: list[RemediationPattern] = Field(default_factory=list)
