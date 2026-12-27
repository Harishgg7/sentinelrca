"""Stage 3: Diagnose (RCA).

Separates symptom from root cause, builds causal chain, optionally invokes LLM
with fenced redacted evidence, runs independent EvidenceVerifier, and calibrates
confidence with honest uncertainty detection.
"""

from __future__ import annotations

import re

from sentinelrca.guardrails.evidence_verifier import EvidenceVerifier, effective_evidence_sources
from sentinelrca.guardrails.injection_scanner import fence_untrusted
from sentinelrca.llm.offline_analyzer import OfflineStructuralAnalyzer
from sentinelrca.llm.response_models import ModelFinding
from sentinelrca.models.incident import telemetry_time
from sentinelrca.models.package import CausalLink, DiagnosisSummary, EvidenceItem
from sentinelrca.orchestrator.state import InvestigationState


def _numbered_evidence(items: list[EvidenceItem]) -> tuple[str, dict[str, tuple[EvidenceItem, list[str]]]]:
    blocks: list[str] = []
    shown: dict[str, tuple[EvidenceItem, list[str]]] = {}
    for item in [e for e in items if not e.injection_flagged][:35]:
        lines = item.content[:1500].splitlines()
        if not any(line.strip() for line in lines):
            continue
        numbered = "\n".join(f"L{index} {line}" for index, line in enumerate(lines, 1))
        heading = f"[{item.evidence_id} | type={item.source_type} | component={item.component} | time={item.timestamp}]"
        blocks.append(fence_untrusted(f"{heading}\n{numbered}", item.source_type, item.evidence_id))
        shown[item.evidence_id] = (item, lines)
    return "\n\n".join(blocks), shown


_GENERIC_FAILURE_MSG_RE = re.compile(
    r"^(?:worker|process|job|task|daemon|service|pipeline|run|container)?\s*"
    r"(?:exited|terminated|stopped|failed|crashed|aborted|errored|died)"
    r"(?:\s+(?:unexpectedly|abnormally|with\s+(?:non-zero\s+)?(?:exit\s+)?(?:code|status)\s*-?\d+))?\.?$",
    re.I,
)
_EXTERNAL_CAUSE_CLAIM_RE = re.compile(
    r"\b(?:change|changed|deploy(?:ed|ment)?|commit|rollback|revert(?:ed)?|"
    r"config(?:uration)?\s+(?:regression|change|update|drift)|upstream\s+(?:outage|delay|failure)|"
    r"iam\s+(?:policy|role)|permission\s+revoked)\b",
    re.I,
)


def _extract_core_log_message(content: str) -> str:
    line = content.splitlines()[0].strip()
    m = re.search(r"\]\s+\S+\s+\([^)]+\):\s*(.+)", line)
    if m:
        line = m.group(1)
    m_err = re.search(r"\berror=([^|]+)", line)
    if m_err:
        line = m_err.group(1)
    return line.split(" | ")[0].strip()


def _cited_evidence_is_generic_only(cited: dict[str, EvidenceItem]) -> bool:
    detail_items = [ev for ev in cited.values() if ev.source_type not in {"alert", "lineage", "ticket", "past_incident"}]
    if not detail_items:
        return True
    for ev in detail_items:
        if ev.source_type not in {"log", "run_metadata"}:
            return False
        msg = _extract_core_log_message(ev.content)
        if not msg or not _GENERIC_FAILURE_MSG_RE.match(msg):
            return False
    return True


def _ground_model_chain(
    state: InvestigationState, raw_chain: list[object], shown: dict[str, tuple[EvidenceItem, list[str]]], *,
    insufficient_evidence: bool,
    has_confirmed_hypothesis: bool,
) -> list[CausalLink]:
    assert state.detection is not None
    origin = state.detection.first_affected_component
    symptom_components = state.detection.alerted_components or [origin]
    onset = state.bundle.failure_onset(origin)
    findings = [ModelFinding.model_validate(item) for item in raw_chain]
    roots = [finding for finding in findings if finding.role == "root_cause"]
    symptoms = [finding for finding in findings if finding.role == "symptom"]
    if not findings or len(symptoms) != 1 or len(roots) > 1 or findings[-1].role != "symptom":
        raise ValueError("Finding roles are incomplete or out of order")
    if roots and (findings[0].role != "root_cause" or insufficient_evidence):
        raise ValueError("Root cause stated with unmet evidence requirements")

    chain: list[CausalLink] = []
    for finding in findings:
        cited: dict[str, EvidenceItem] = {}
        for citation in finding.citations:
            record = shown.get(citation.evidence_id)
            if record is None:
                raise ValueError("Citation references an unseen or flagged record")
            item, lines = record
            if citation.line > len(lines) or not lines[citation.line - 1].strip():
                raise ValueError("Citation references a missing evidence line")
            cited[item.evidence_id] = item
            if finding.role == "root_cause" and item.source_type in {"change", "git_diff", "git_log"}:
                timestamp = telemetry_time(item.timestamp) if item.timestamp else None
                if onset and timestamp and timestamp > onset:
                    raise ValueError("Root cause cites a change after the failure")

        if finding.role == "root_cause":
            if finding.component != origin or not any(
                item.source_type not in {"alert", "lineage", "ticket", "past_incident"}
                and (item.component == origin or origin.lower() in item.content.lower())
                for item in cited.values()
            ):
                raise ValueError("Root cause lacks a source tied to the affected component")
            if not has_confirmed_hypothesis:
                if _cited_evidence_is_generic_only(cited):
                    raise ValueError("Cited evidence only states a generic failure without an underlying cause")
                if _EXTERNAL_CAUSE_CLAIM_RE.search(finding.description) and not any(
                    item.source_type in {"change", "git_diff", "git_log", "config", "source_data", "lineage"}
                    for item in cited.values()
                ):
                    raise ValueError("Root cause attributes failure to an unretrieved change, config, or upstream event")
        if finding.role == "symptom" and (
            finding.component not in symptom_components
            or not any(item.component == finding.component for item in cited.values())
        ):
            raise ValueError("Symptom lacks a source tied to the affected component")
        chain.append(CausalLink(
            step=len(chain) + 1, role=finding.role, component=finding.component,
            description=finding.description, evidence_ids=list(cited),
        ))
    return chain


def run_diagnose(state: InvestigationState) -> list[str]:
    """Run diagnosis and return list of missing critical sources (if loop-back recommended)."""
    assert state.playbook is not None and state.detection is not None
    state.emit("diagnose", "stage_enter", f"Starting Stage 3: Diagnose (iteration #{state.iteration})")

    analyzer = OfflineStructuralAnalyzer()
    verifier = EvidenceVerifier()

    symptom_summary: str | None = None
    root_cause_summary: str | None = None
    causal_chain: list[CausalLink] = []
    model_grounded_root_cause = False

    # Optional external LLM synthesis over strictly redacted, fenced evidence
    if state.llm.provider != "offline" and not state.detection.is_false_alarm:
        evidence, shown = _numbered_evidence([
            item for item in state.ledger.items if item.source_type != "alert"
            or item.source_ref in state.detection.grouped_alert_ids
        ])
        available_sources = effective_evidence_sources([item for item, _ in shown.values()])
        missing = [source for source in state.playbook.evidence_requirements.critical_sources
                   if source not in available_sources]
        has_confirmed_hypothesis = any(h.status == "confirmed" for h in state.hypotheses)
        payload = {
            "failure_class": state.detection.failure_class,
            "first_affected_component": state.detection.first_affected_component,
            "alerted_components": state.detection.alerted_components,
            "hypotheses": [h.model_dump() for h in state.hypotheses],
            "has_confirmed_hypothesis": has_confirmed_hypothesis,
            "human_feedback": state.human_feedback,
            "missing_critical_sources": missing,
            "telemetry_gaps": state.telemetry_gaps,
            "fenced_evidence": evidence,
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
                causal_chain = _ground_model_chain(
                    state, llm_out["causal_chain"], shown,
                    insufficient_evidence=bool(missing or state.telemetry_gaps),
                    has_confirmed_hypothesis=has_confirmed_hypothesis,
                )
            except ValueError as exc:
                state.emit(
                    "diagnose",
                    "verification_check",
                    f"Model findings overruled ({exc}). Using structural analysis.",
                )
            else:
                root_cause_summary = next((link.description for link in causal_chain if link.role == "root_cause"), None)
                model_grounded_root_cause = root_cause_summary is not None
                symptom_summary = causal_chain[-1].description
                state.emit("diagnose", "verification_check", f"Accepted {len(causal_chain)} model finding(s) with numbered evidence citations.")

    if not causal_chain:
        symptom_summary, root_cause_summary, causal_chain = analyzer.synthesize_diagnosis(
            bundle=state.bundle,
            playbook=state.playbook,
            ledger=state.ledger,
            first_component=state.detection.first_affected_component,
            alerted_components=state.detection.alerted_components,
            hypotheses=state.hypotheses,
            is_false_alarm=state.detection.is_false_alarm,
            grouped_alert_ids=state.detection.grouped_alert_ids,
        )

    # Independent verification & confidence calibration
    verified_chain, warnings, breakdown, uncertainty = verifier.verify_and_calibrate(
        causal_chain=causal_chain,
        hypotheses=state.hypotheses,
        evidence_catalog=state.ledger.items,
        playbook=state.playbook,
        is_false_alarm=state.detection.is_false_alarm,
        telemetry_gaps=state.telemetry_gaps,
        suppressed_alert_ids=state.detection.suppressed_noise_ids,
        duplicate_alert_ids=state.detection.duplicate_alert_ids,
        model_grounded_root_cause=model_grounded_root_cause,
    )

    if uncertainty.is_uncertain:
        first_check = uncertainty.recommended_next_checks[0] if uncertainty.recommended_next_checks else ""
        root_cause_summary = (
            f"Inconclusive (root cause remains unconfirmed). "
            f"Investigate {state.detection.first_affected_component} first."
            + (f" Recommended check: {first_check}" if first_check else "")
        )

    disconnected_alerts = [
        comp
        for comp in state.detection.alerted_components
        if comp != state.detection.first_affected_component
        and comp not in state.detection.downstream_impacted
    ]
    if disconnected_alerts and not state.detection.is_false_alarm:
        note = (
            f"Simultaneous alerts on disjoint components ({', '.join(disconnected_alerts)}) "
            f"have no lineage path from {state.detection.first_affected_component}; triage as possible concurrent faults."
        )
        if note not in uncertainty.recommended_next_checks:
            uncertainty.recommended_next_checks.append(note)

    # References can pass verification while the overall causal claim remains
    # unresolved. Keep candidate explanations in Findings as hypotheses.
    published_chain = [
        link for link in verified_chain
        if link.evidence_ids and (not uncertainty.is_uncertain or link.role == "symptom")
    ]
    cited_ids = sorted({eid for link in published_chain for eid in link.evidence_ids})
    conclusion = (
        "false_alarm"
        if state.detection.is_false_alarm
        else ("inconclusive" if uncertainty.is_uncertain else "confirmed")
    )
    ordered_chain = [
        link.model_copy(update={"step": step})
        for step, link in enumerate(published_chain, 1)
    ]
    confirmed_findings = [
        f"Step {link.step} ({link.role}, {link.component}): {link.description} [{', '.join(link.evidence_ids)}]"
        for link in ordered_chain
        if link.verified and link.evidence_ids
    ]
    for hyp in state.hypotheses:
        if hyp.status == "confirmed" and hyp.supporting_evidence_ids:
            confirmed_findings.append(f"{hyp.hypothesis_id}: {hyp.rationale}")

    open_assumptions: list[str] = []
    for link in verified_chain:
        if not link.verified:
            open_assumptions.append(f"Unverified causal claim ({link.component}): {link.description}")
    for hyp in state.hypotheses:
        if hyp.status in {"open", "inconclusive"}:
            open_assumptions.append(f"Unproven hypothesis {hyp.hypothesis_id}: {hyp.statement}")
    for gap in uncertainty.missing_evidence:
        if gap not in open_assumptions:
            open_assumptions.append(gap)

    state.diagnosis = DiagnosisSummary(
        conclusion=conclusion,
        symptom_summary=symptom_summary or "",
        root_cause_summary=root_cause_summary or "",
        causal_chain=ordered_chain,
        evidence_ids_cited=cited_ids,
        confirmed_findings=confirmed_findings,
        open_assumptions=open_assumptions,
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
