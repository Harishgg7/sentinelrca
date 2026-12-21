"""Stage 3: Diagnose (RCA).

Separates symptom from root cause, builds causal chain, optionally invokes LLM
with fenced redacted evidence, runs independent EvidenceVerifier, and calibrates
confidence with honest uncertainty detection.
"""

from __future__ import annotations

import re

from sentinelrca.guardrails.evidence_verifier import EvidenceVerifier
from sentinelrca.llm.offline_analyzer import OfflineStructuralAnalyzer
from sentinelrca.models.package import CausalLink, DiagnosisSummary
from sentinelrca.orchestrator.state import InvestigationState


def run_diagnose(state: InvestigationState) -> list[str]:
    """Run diagnosis and return list of missing critical sources (if loop-back recommended)."""
    assert state.playbook is not None and state.detection is not None
    state.emit("diagnose", "stage_enter", f"Starting Stage 3: Diagnose (iteration #{state.iteration})")

    analyzer = OfflineStructuralAnalyzer()
    verifier = EvidenceVerifier()

    symptom_summary: str | None = None
    root_cause_summary: str | None = None
    causal_chain: list[CausalLink] = []

    # Optional external LLM synthesis over strictly redacted, fenced evidence
    if state.llm.provider != "offline" and not state.detection.is_false_alarm:
        payload = {
            "incident_title": state.bundle.metadata.title,
            "failure_class": state.detection.failure_class,
            "first_affected_component": state.detection.first_affected_component,
            "alerted_components": state.detection.alerted_components,
            "hypotheses": [h.model_dump() for h in state.hypotheses],
            "human_feedback": state.human_feedback,
            "fenced_evidence": state.ledger.format_for_llm(max_items=35),
        }
        llm_out = state.consult_model("diagnose_rca", payload)
        state.emit(
            "diagnose",
            "llm_call",
            f"LLM diagnose_rca ({state.llm.provider}/{state.llm.usage.model}) → "
            + ("JSON received" if llm_out else "fallback to structural analyzer"),
            {"total_tokens": state.llm.usage.total_tokens},
        )
        if llm_out and isinstance(llm_out.get("causal_chain"), list):
            try:
                candidates = [CausalLink.model_validate(item) for item in llm_out["causal_chain"]]
                for link in candidates:
                    cited = [state.ledger.get(eid) for eid in link.evidence_ids]
                    quotes = re.findall(r'"([^"]{8,120})"', link.description)
                    if not quotes or not cited or any(ev is None or ev.injection_flagged for ev in cited):
                        raise ValueError("Missing clean cited evidence")
                    if not all(any(quote in ev.content for ev in cited if ev) for quote in quotes):
                        raise ValueError("Excerpt not found in cited evidence")
                root = next(link for link in candidates if link.role == "root_cause")
                symptom = next(link for link in candidates if link.role == "symptom")
                root_cause_summary = root.description
                symptom_summary = symptom.description
                causal_chain = candidates
            except (ValueError, StopIteration):
                state.emit("diagnose", "verification_check", "Model findings lacked usable excerpts. Using structural analysis.")

    if not causal_chain:
        symptom_summary, root_cause_summary, causal_chain = analyzer.synthesize_diagnosis(
            bundle=state.bundle,
            playbook=state.playbook,
            ledger=state.ledger,
            first_component=state.detection.first_affected_component,
            alerted_components=state.detection.alerted_components,
            hypotheses=state.hypotheses,
            is_false_alarm=state.detection.is_false_alarm,
        )

    # Independent verification & confidence calibration
    verified_chain, warnings, breakdown, uncertainty = verifier.verify_and_calibrate(
        causal_chain=causal_chain,
        hypotheses=state.hypotheses,
        evidence_catalog=state.ledger.items,
        playbook=state.playbook,
        is_false_alarm=state.detection.is_false_alarm,
        telemetry_gaps=state.telemetry_gaps,
    )

    if uncertainty.is_uncertain:
        root_cause_summary = f"Root cause remains unconfirmed. Investigate {state.detection.first_affected_component} first."

    cited_ids = sorted({eid for link in verified_chain for eid in link.evidence_ids})
    state.diagnosis = DiagnosisSummary(
        symptom_summary=symptom_summary or "",
        root_cause_summary=root_cause_summary or "",
        causal_chain=verified_chain,
        evidence_ids_cited=cited_ids,
        verification_warnings=warnings,
        confidence_breakdown=breakdown,
        honest_uncertainty=uncertainty,
    )

    state.emit(
        "diagnose",
        "verification_check",
        f"EvidenceVerifier: {sum(1 for c in verified_chain if c.verified)}/{len(verified_chain)} "
        f"causal link(s) verified, confidence={breakdown.final_score:.2f}, uncertain={uncertainty.is_uncertain}",
        {
            "verification_warnings": warnings,
            "confidence": breakdown.final_score,
            "missing_evidence": uncertainty.missing_evidence,
        },
    )
    state.emit("diagnose", "stage_exit", f"Diagnosis complete (confidence={breakdown.final_score:.2f})")

    return uncertainty.missing_evidence if uncertainty.is_uncertain else []
