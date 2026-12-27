"""Shared mutable state for one SentinelRCA investigation run."""

from __future__ import annotations

import json
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sentinelrca.config import OutcomeTarget, Settings
from sentinelrca.guardrails.injection_scanner import PromptInjectionScanner, fence_untrusted
from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer
from sentinelrca.guardrails.secret_redactor import SecretRedactor
from sentinelrca.llm.base import LLMClient
from sentinelrca.models.incident import IncidentBundle
from sentinelrca.models.package import (
    DetectionSummary,
    DiagnosisSummary,
    LineageSubgraph,
    RemediationProposal,
    TimelineEvent,
)
from sentinelrca.models.playbook import Playbook
from sentinelrca.models.trace import ConfidenceCheckpoint, HypothesisRecord, LoopRecord, TraceEvent
from sentinelrca.tools.evidence_ledger import EvidenceLedger
from sentinelrca.tools.registry import ReadOnlyToolRegistry


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _process_peak_memory_mb() -> float:
    """Measure process peak RSS memory in MiB using OS-native stdlib interfaces."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            pmc = _ProcessMemoryCounters()
            pmc.cb = ctypes.sizeof(pmc)
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
        except Exception:
            return 0.0
    try:
        import resource  # type: ignore[import-not-found]

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes; Linux reports KiB
        mb = rss / (1024 * 1024) if sys.platform == "darwin" else rss / 1024.0
        return round(mb, 2)
    except Exception:
        return 0.0


@dataclass
class InvestigationState:
    bundle: IncidentBundle
    settings: Settings
    outcome_target: OutcomeTarget
    run_id: str
    started_at: str
    start_monotonic: float
    llm: LLMClient
    redactor: SecretRedactor
    injection_scanner: PromptInjectionScanner
    enforcer: ReadOnlyEnforcer
    ledger: EvidenceLedger
    registry: ReadOnlyToolRegistry
    event_callback: Callable[[TraceEvent], None] | None = None

    # Control state
    iteration: int = 0
    human_feedback: str | None = None
    telemetry_gaps: list[str] = field(default_factory=list)
    attempted_investigation_tools: set[tuple[str, tuple[tuple[str, str | int], ...]]] = field(default_factory=set)
    planner_requests: int = 0

    # Stage outputs
    playbook: Playbook | None = None
    detection: DetectionSummary | None = None
    hypotheses: list[HypothesisRecord] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    lineage_subgraph: LineageSubgraph = field(default_factory=LineageSubgraph)
    correlated_changes: list[dict[str, Any]] = field(default_factory=list)
    past_incident_matches: list[dict[str, Any]] = field(default_factory=list)
    diagnosis: DiagnosisSummary | None = None
    remediation: RemediationProposal | None = None

    # Trace & loop history
    events: list[TraceEvent] = field(default_factory=list)
    loops: list[LoopRecord] = field(default_factory=list)
    confidence_history: list[ConfidenceCheckpoint] = field(default_factory=list)
    start_cpu: float = field(default_factory=time.process_time)

    def consult_model(self, prompt_name: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        if self.budget_exceeded():
            self.emit("investigate", "budget_warning", "Model call skipped: run budget reached.")
            return None
        remaining_seconds = self.settings.wall_clock_budget_seconds - self.elapsed_seconds()
        self.llm.request_timeout = min(75.0, max(0.05, remaining_seconds))
        payload = self.redactor.redact_obj(payload)
        # Ledger entries have already been fenced individually. Treat the
        # remaining input, including derived summaries, as incident data.
        evidence = payload.pop("fenced_evidence", "")
        context = fence_untrusted(json.dumps(payload), "incident_context", "context")
        result = self.llm.complete_json(prompt_name, f"{context}\n{evidence}")
        if not result:
            reason = self.llm.usage.fallback_reason or "No structured response"
            self.emit("investigate", "llm_call", f"{prompt_name}: {reason}. Continuing with local analysis.")
        return result

    def emit(
        self,
        stage: str,
        event_type: str,
        summary: str,
        details: dict[str, Any] | None = None,
    ) -> TraceEvent:
        ev = TraceEvent(
            event_id=f"TR-{len(self.events) + 1:03d}",
            timestamp=utc_now(),
            stage=stage,
            iteration=self.iteration,
            event_type=event_type,  # type: ignore[arg-type]
            summary=self.redactor.redact_text(summary)[0],
            details=self.redactor.redact_obj(details or {}),
        )
        self.events.append(ev)
        if self.event_callback:
            self.event_callback(ev)
        return ev

    def record_loop(
        self,
        *,
        from_stage: str,
        to_stage: str,
        trigger: str,
        reason: str,
        targeted_missing_evidence: list[str] | None = None,
    ) -> LoopRecord:
        self.iteration += 1
        rec = LoopRecord(
            loop_id=f"LOOP-{len(self.loops) + 1:02d}-{uuid.uuid4().hex[:4]}",
            iteration=self.iteration,
            from_stage=from_stage,
            to_stage=to_stage,
            trigger=trigger,
            reason=self.redactor.redact_text(reason)[0],
            targeted_missing_evidence=self.redactor.redact_obj(targeted_missing_evidence or []),
            timestamp=utc_now(),
        )
        self.loops.append(rec)
        self.emit(
            from_stage,
            "loop_recorded",
            f"Loop #{self.iteration}: {from_stage} → {to_stage} ({trigger})",
            rec.model_dump(),
        )
        return rec

    def elapsed_seconds(self) -> float:
        return round(time.monotonic() - self.start_monotonic, 3)

    def cpu_seconds(self) -> float:
        return round(max(0.0, time.process_time() - self.start_cpu), 4)

    def peak_memory_mb(self) -> float:
        return _process_peak_memory_mb()

    def budget_exceeded(self) -> bool:
        return (
            self.elapsed_seconds() >= self.settings.wall_clock_budget_seconds
            or self.llm.usage.total_tokens >= self.settings.max_tokens
            or self.llm.usage.attempted_calls >= self.settings.max_llm_calls
        )
