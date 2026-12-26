"""Evidence grounding verifier and honest uncertainty calibration (Rules 4 & 8)."""

from __future__ import annotations

import re

from sentinelrca.models.package import (
    CausalLink,
    ConfidenceBreakdown,
    EvidenceItem,
    HonestUncertainty,
)
from sentinelrca.models.playbook import Playbook
from sentinelrca.models.trace import HypothesisRecord


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def _extract_git_paths(item: EvidenceItem) -> list[str]:
    if item.source_type == "repo_file" and item.source_ref:
        return [item.source_ref]
    paths: list[str] = []
    for line in item.content.splitlines():
        m = re.match(r"^\+\+\+\s+b/(.+)$", line.strip())
        if m and m.group(1) != "/dev/null":
            paths.append(m.group(1).strip())
    return paths


def _identifies_component(
    item: EvidenceItem,
    component: str,
    evidence_catalog: list[EvidenceItem],
) -> bool:
    if item.component == component:
        return True
    if item.source_type != "alert" and re.search(
        rf"(?<![\w.-]){re.escape(component)}(?![\w.-])", item.content, re.I
    ):
        return True
    if item.component is None and item.source_type in {"git_diff", "repo_file"}:
        paths = _extract_git_paths(item)
        if paths and any(
            not ev.injection_flagged
            and ev.component == component
            and any(p in ev.content for p in paths)
            for ev in evidence_catalog
        ):
            return True
    return False


class EvidenceVerifier:
    """Checks that every RCA claim cites real retrieved evidence and calibrates confidence."""

    def verify_and_calibrate(
        self,
        *,
        causal_chain: list[CausalLink],
        hypotheses: list[HypothesisRecord],
        evidence_catalog: list[EvidenceItem],
        playbook: Playbook,
        is_false_alarm: bool = False,
        telemetry_gaps: list[str] | None = None,
        suppressed_alert_ids: list[str] | None = None,
        duplicate_alert_ids: list[str] | None = None,
    ) -> tuple[list[CausalLink], list[str], ConfidenceBreakdown, HonestUncertainty]:
        by_id = {ev.evidence_id: ev for ev in evidence_catalog}
        warnings: list[str] = []
        suppressed = set(suppressed_alert_ids or []) | set(duplicate_alert_ids or [])

        total_citations = 0
        valid_citations = 0
        verified_chain: list[CausalLink] = []

        for link in causal_chain:
            valid_ids: list[str] = []
            missing_ids: list[str] = []
            irrelevant_ids: list[str] = []
            for eid in link.evidence_ids:
                total_citations += 1
                item = by_id.get(eid)
                if item and not item.injection_flagged and not (
                    item.source_type == "alert" and item.source_ref in suppressed
                ):
                    # Lineage records can link several components. Other records
                    # should identify the component directly or in their content.
                    identifies_component = _identifies_component(item, link.component, evidence_catalog)
                    if not identifies_component:
                        irrelevant_ids.append(eid)
                        warnings.append(f"Causal step {link.step} cited unrelated evidence ID '{eid}'.")
                        continue
                    valid_ids.append(eid)
                    valid_citations += 1
                else:
                    missing_ids.append(eid)
                    warnings.append(
                        f"Causal step {link.step} cited unavailable, flagged, suppressed, or duplicate evidence ID '{eid}'."
                    )

            # Check quoted literals in description against cited evidence corpus (if any quotes >= 8 chars)
            corpus = _normalize(" ".join(by_id[eid].content for eid in valid_ids))
            quote_warnings: list[str] = []
            for quoted in re.findall(r'"([^"]{8,80})"', link.description):
                if corpus and _normalize(quoted) not in corpus:
                    # Allow soft overlap if >= 60% of tokens exist in corpus
                    q_tokens = set(re.findall(r"[a-z0-9_]{3,}", quoted.lower()))
                    c_tokens = set(re.findall(r"[a-z0-9_]{3,}", corpus))
                    if q_tokens and len(q_tokens & c_tokens) / len(q_tokens) < 0.6:
                        quote_warnings.append(f"Quote not verbatim in cited evidence: \"{quoted[:50]}\"")

            relevant = any(
                _identifies_component(by_id[eid], link.component, evidence_catalog)
                and (link.role != "root_cause" or by_id[eid].source_type not in {"alert", "lineage", "ticket", "past_incident"})
                for eid in valid_ids
            )
            verified = relevant and not missing_ids and not quote_warnings
            if valid_ids and not relevant:
                quote_warnings.append("Citations do not identify the component named in this finding.")
            note_parts: list[str] = []
            if irrelevant_ids:
                note_parts.append(f"Unrelated citations removed: {', '.join(irrelevant_ids)}")
            if missing_ids:
                note_parts.append(f"Missing IDs removed: {', '.join(missing_ids)}")
            if not valid_ids:
                note_parts.append("No valid retrieved evidence linked to this claim.")
            note_parts.extend(quote_warnings)
            warnings.extend(f"Step {link.step}: {qw}" for qw in quote_warnings)

            verified_chain.append(
                link.model_copy(
                    update={
                        "evidence_ids": valid_ids,
                        "verified": verified,
                        "verification_note": "; ".join(note_parts) if note_parts else "Citation and component checked.",
                    }
                )
            )

        # Also validate hypothesis citations
        for hyp in hypotheses:
            bad = [eid for eid in hyp.supporting_evidence_ids + hyp.refuting_evidence_ids if eid not in by_id]
            if bad:
                warnings.append(f"Hypothesis {hyp.hypothesis_id} referenced unknown evidence IDs: {', '.join(bad)}")

        # Compute objective confidence components (exclude duplicate & suppressed alerts)
        req = playbook.evidence_requirements
        active_evidence = [
            ev
            for ev in evidence_catalog
            if not (ev.source_type == "alert" and ev.source_ref in suppressed)
        ]
        distinct_sources = {ev.source_type for ev in active_evidence if not ev.injection_flagged}
        evidence_coverage = min(1.0, len(active_evidence) / max(1, req.min_evidence_items + 2))
        source_diversity = min(1.0, len(distinct_sources) / max(1, req.min_distinct_sources + 2))

        if hypotheses:
            scores = sorted((h.score for h in hypotheses), reverse=True)
            top = scores[0]
            runner_up = scores[1] if len(scores) > 1 else 0.0
            hypothesis_separation = max(0.0, min(1.0, 0.5 * top + 0.5 * (top - runner_up + 0.25)))
        else:
            hypothesis_separation = 0.2

        verification_pass_rate = (
            (valid_citations / total_citations) if total_citations > 0 else (0.0 if not is_false_alarm else 0.8)
        )

        # Missing critical sources from playbook
        missing_sources = [s for s in req.critical_sources if s not in distinct_sources]
        penalties: list[str] = []

        raw_score = (
            0.25 * evidence_coverage
            + 0.20 * source_diversity
            + 0.30 * hypothesis_separation
            + 0.25 * verification_pass_rate
        )
        final_score = raw_score

        if missing_sources:
            penalty = min(0.30, 0.12 * len(missing_sources))
            final_score -= penalty
            penalties.append(f"Missing critical sources ({', '.join(missing_sources)}): -{penalty:.2f}")

        gaps = list(telemetry_gaps or [])
        if gaps:
            penalty = min(0.35, 0.14 * len(gaps))
            final_score -= penalty
            penalties.append(f"Telemetry gaps detected ({len(gaps)}): -{penalty:.2f}")

        if warnings:
            penalty = min(0.25, 0.08 * len(warnings))
            final_score -= penalty
            penalties.append(f"Verification warnings ({len(warnings)}): -{penalty:.2f}")

        conflicting_hyps = [
            h for h in hypotheses if h.supporting_evidence_ids and h.refuting_evidence_ids
        ]
        top_hyp_score = max((h.score for h in hypotheses), default=0.0)
        confirmed_hyps = [h for h in hypotheses if h.status == "confirmed"]
        tied_confirmed_hyps = [
            h for h in confirmed_hyps if abs(h.score - top_hyp_score) <= 0.02
        ]
        has_tied_confirmed = (not is_false_alarm) and len(tied_confirmed_hyps) >= 2

        if conflicting_hyps:
            conflict_ids = ", ".join(h.hypothesis_id for h in conflicting_hyps)
            penalty = min(0.25, 0.12 * len(conflicting_hyps))
            final_score -= penalty
            penalties.append(f"Contradictory hypothesis evidence ({conflict_ids}): -{penalty:.2f}")

        if has_tied_confirmed:
            tied_ids = ", ".join(h.hypothesis_id for h in tied_confirmed_hyps)
            penalty = 0.15
            final_score -= penalty
            penalties.append(f"Ambiguous tied confirmed hypotheses ({tied_ids}): -{penalty:.2f}")

        if playbook.is_fallback:
            final_score = min(final_score, playbook.confidence_cap)
            penalties.append(f"Fallback playbook cap applied (max {playbook.confidence_cap:.2f})")

        final_score = max(0.10, min(playbook.confidence_cap, round(final_score, 3)))

        if is_false_alarm:
            # An auto-recovered alert with healthy runs, baseline metrics, and zero SLA breach
            # should report high confidence in its benign classification (not be penalized for
            # lacking a broken deployment/change record), unless hypotheses conflict.
            healthy_sources = len(distinct_sources & {"alert", "metric", "run_metadata", "log", "lineage"})
            final_score = round(min(0.92, 0.78 + 0.03 * healthy_sources), 3)
            if conflicting_hyps:
                conflict_ids = ", ".join(h.hypothesis_id for h in conflicting_hyps)
                conflict_penalty = min(0.25, 0.12 * len(conflicting_hyps))
                final_score = max(0.10, round(final_score - conflict_penalty, 3))
                penalties = [f"Contradictory hypothesis evidence ({conflict_ids}): -{conflict_penalty:.2f}"]
            else:
                penalties = []
            missing_sources = []
            gaps = []
            verification_pass_rate = 1.0 if valid_citations > 0 else 0.85

        unresolved_contradiction = bool(conflicting_hyps) and (
            not confirmed_hyps
            or max(h.score for h in conflicting_hyps) >= top_hyp_score - 0.15
        )
        no_confirmed_hypothesis = (not is_false_alarm) and (not confirmed_hyps)

        missing_evidence: list[str] = []
        for s in missing_sources:
            missing_evidence.append(f"No '{s}' evidence available for the incident window.")
        missing_evidence.extend(gaps)
        if unresolved_contradiction:
            missing_evidence.append(
                f"Contradictory observations across hypothesis ({', '.join(h.hypothesis_id for h in conflicting_hyps)}); corroboration required."
            )
        if has_tied_confirmed:
            missing_evidence.append(
                f"Multiple confirmed hypotheses tie near top score ({', '.join(h.hypothesis_id for h in tied_confirmed_hyps)}); disambiguation required."
            )
        if no_confirmed_hypothesis:
            if (
                "change" not in distinct_sources
                and "git_diff" not in distinct_sources
                and not any("change" in g.lower() for g in missing_evidence)
            ):
                missing_evidence.append(
                    "No recent configuration, code, or infrastructure change was found before the failure."
                )
            missing_evidence.append(
                "No candidate root-cause hypothesis was corroborated by logs, diffs, metrics, or data profiles."
            )
        if not verified_chain or not any(c.verified for c in verified_chain):
            missing_evidence.append("No fully verified causal link citing retrieved evidence.")

        is_uncertain = unresolved_contradiction or (
            (not is_false_alarm)
            and (
                final_score < 0.62
                or bool(gaps)
                or bool(missing_sources)
                or has_tied_confirmed
                or no_confirmed_hypothesis
                or not any(c.verified and c.role == "root_cause" for c in verified_chain)
            )
        )
        if is_uncertain:
            final_score = min(final_score, 0.54)
        next_checks: list[str] = []
        if is_uncertain:
            if unresolved_contradiction:
                next_checks.append("Reconcile conflicting telemetry (compare timestamps, sampling windows, and raw records).")
            if has_tied_confirmed:
                next_checks.append("Gather discriminating telemetry to separate tied competing hypotheses.")
            if "log" in missing_sources or any("log" in g.lower() for g in gaps):
                next_checks.append("Retrieve raw application/pipeline worker logs for the upstream window.")
            if "change" in missing_sources or "git_diff" in missing_sources or any("change" in g.lower() or "git" in g.lower() for g in gaps):
                next_checks.append("Inspect deployment/config/git diff history for the upstream component.")
            if "source_data" in missing_sources:
                next_checks.append("Profile source dataset schema and null/duplicate rates before the alert.")
            if "config" in missing_sources:
                next_checks.append("Collect effective runtime configuration and resource limits.")
            if no_confirmed_hypothesis and not unresolved_contradiction and not has_tied_confirmed:
                next_checks.append(
                    "Collect full worker/system logs with error codes or stack traces, recent deployment diffs, and host resource metrics."
                )
            if not next_checks:
                next_checks.append("Expand telemetry retention window and request manual SME verification.")

        uncertainty_reason = None
        if is_uncertain:
            if unresolved_contradiction:
                uncertainty_reason = (
                    "Retrieved telemetry contains contradictory evidence, so no high-confidence root cause can be claimed."
                )
            elif has_tied_confirmed:
                uncertainty_reason = (
                    "Multiple confirmed hypotheses tie near the top score, so no single root cause can be claimed with high confidence."
                )
            elif no_confirmed_hypothesis and not missing_sources and not gaps:
                uncertainty_reason = (
                    "Retrieved signals show a failure symptom without a corroborated root-cause mechanism, so the cause remains unconfirmed."
                )
            else:
                uncertainty_reason = (
                    "Evidence is incomplete or insufficient for a high-confidence root cause claim."
                )

        breakdown = ConfidenceBreakdown(
            raw_score=round(raw_score, 3),
            final_score=final_score,
            evidence_coverage=round(evidence_coverage, 3),
            source_diversity=round(source_diversity, 3),
            hypothesis_separation=round(hypothesis_separation, 3),
            verification_pass_rate=round(verification_pass_rate, 3),
            penalties=penalties,
        )
        uncertainty = HonestUncertainty(
            is_uncertain=is_uncertain,
            reason=uncertainty_reason,
            missing_evidence=missing_evidence,
            recommended_next_checks=next_checks,
        )
        return verified_chain, warnings, breakdown, uncertainty
