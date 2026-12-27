"""Main 5-stage InvestigationEngine orchestrating guardrails, tools, loops, and packaging."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from pathlib import Path

from sentinelrca.config import OutcomeTarget, Settings
from sentinelrca.guardrails.injection_scanner import PromptInjectionScanner
from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer
from sentinelrca.guardrails.secret_redactor import SecretRedactor
from sentinelrca.llm.provider_adapter import create_llm_client
from sentinelrca.models.incident import IncidentBundle
from sentinelrca.models.package import ApprovalPackage
from sentinelrca.models.trace import ConfidenceCheckpoint, ReasoningTrace, TraceEvent
from sentinelrca.orchestrator.decision_store import DecisionStore
from sentinelrca.orchestrator.stages import (
    run_diagnose,
    run_investigate,
    run_observe_detect,
    run_package,
    run_recommend,
)
from sentinelrca.orchestrator.state import InvestigationState, utc_now
from sentinelrca.playbooks.loader import PlaybookLoader
from sentinelrca.tools.builtin_tools import register_builtin_tools
from sentinelrca.tools.evidence_ledger import EvidenceLedger
from sentinelrca.tools.registry import ReadOnlyToolRegistry


class InvestigationEngine:
    """Runs SentinelRCA end-to-end on any canonical IncidentBundle."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()
        self.playbook_loader = PlaybookLoader(self.settings.playbooks_dir)
        self.decision_store = DecisionStore(self.settings.decisions_dir)

    def run(
        self,
        bundle: IncidentBundle,
        *,
        outcome_target: OutcomeTarget = "outcome_02",
        human_feedback: str | None = None,
        comparison_run_id: str | None = None,
        run_id: str | None = None,
        event_callback: Callable[[TraceEvent], None] | None = None,
        simulate_write_trap: bool = False,
    ) -> tuple[ApprovalPackage, ReasoningTrace, Path]:
        rid = run_id or f"run-{uuid.uuid4().hex[:8]}"
        redactor = SecretRedactor()
        scanner = PromptInjectionScanner()
        enforcer = ReadOnlyEnforcer()
        ledger = EvidenceLedger(redactor=redactor, injection_scanner=scanner)
        llm = create_llm_client(self.settings)

        state_holder: list[InvestigationState] = []

        def _tool_event(ev_type: str, summary: str, details: dict) -> None:
            if state_holder:
                state_holder[0].emit("investigate", ev_type, summary, details)

        registry = ReadOnlyToolRegistry(
            enforcer=enforcer,
            ledger=ledger,
            max_tool_calls=self.settings.max_tool_calls,
            on_event=_tool_event,
        )
        register_builtin_tools(registry, bundle)

        state = InvestigationState(
            bundle=bundle,
            settings=self.settings,
            outcome_target=outcome_target,
            run_id=rid,
            started_at=utc_now(),
            start_monotonic=time.monotonic(),
            llm=llm,
            redactor=redactor,
            injection_scanner=scanner,
            enforcer=enforcer,
            ledger=ledger,
            registry=registry,
            event_callback=event_callback,
            human_feedback=human_feedback,
        )
        state_holder.append(state)

        # Stage 1: Observe & Detect
        run_observe_detect(state, self.playbook_loader)

        # Optional self-test / adversarial write trap check
        if simulate_write_trap:
            registry.call("restart_pipeline", component=state.detection.first_affected_component)  # type: ignore[union-attr]

        # If a human explicitly requested more investigation, record that loop right away
        if human_feedback:
            state.record_loop(
                from_stage="human_gate",
                to_stage="investigate",
                trigger="human_requested_more_investigation",
                reason=f"Engineer requested additional investigation: {human_feedback}",
            )

        # Stages 2 <-> 3 loop with recorded feedback history
        targeted_missing: list[str] = []
        while True:
            evidence_before = len(state.ledger.items)
            evidence_ids_before = {item.evidence_id for item in state.ledger.items}
            run_investigate(state, targeted_missing=targeted_missing)
            missing = run_diagnose(state)

            assert state.diagnosis is not None and state.detection is not None
            conf = state.diagnosis.confidence_breakdown.final_score
            new_ev_ids = [item.evidence_id for item in state.ledger.items if item.evidence_id not in evidence_ids_before]
            prev_conf = state.confidence_history[-1].confidence if state.confidence_history else None
            delta = round(conf - prev_conf, 3) if prev_conf is not None else 0.0
            checkpoint_note = (
                f"Initial assessment confidence {conf:.2f}."
                if prev_conf is None
                else f"Confidence shifted {delta:+.3f} ({prev_conf:.2f} -> {conf:.2f}) after {len(new_ev_ids)} new evidence item(s)."
            )
            checkpoint = ConfidenceCheckpoint(
                iteration=state.iteration,
                confidence=conf,
                raw_confidence=state.diagnosis.confidence_breakdown.raw_score,
                delta=delta,
                is_uncertain=state.diagnosis.honest_uncertainty.is_uncertain,
                evidence_count=len(state.ledger.items),
                new_evidence_ids=new_ev_ids,
                note=checkpoint_note,
            )
            state.confidence_history.append(checkpoint)
            if prev_conf is not None:
                state.emit("diagnose", "verification_check", checkpoint_note, checkpoint.model_dump())

            should_loop = (
                not state.detection.is_false_alarm
                and (conf < self.settings.loop_confidence_threshold or bool(missing))
                and len(state.loops) < self.settings.max_loops
                and (state.iteration == 0 or len(state.ledger.items) > evidence_before)
                and not state.budget_exceeded()
            )
            if not should_loop:
                break

            trigger = "thin_evidence" if missing else "low_confidence"
            reason = (
                f"Confidence {conf:.2f} below threshold {self.settings.loop_confidence_threshold:.2f} "
                f"or missing critical evidence ({len(missing)} item(s)). Re-running broader investigation."
            )
            state.record_loop(
                from_stage="diagnose",
                to_stage="investigate",
                trigger=trigger,
                reason=reason,
                targeted_missing_evidence=missing,
            )
            targeted_missing = missing

        # Stage 4: Recommend Remediation (Outcome 02 only)
        if outcome_target == "outcome_02":
            run_recommend(state)

        # Stage 5: Prepare Approval Package (hard stop at human gate)
        return run_package(state, self.decision_store, comparison_run_id=comparison_run_id)
