"""Stage 4: Recommend Remediation (strictly PROPOSED — NOT APPLIED)."""

from __future__ import annotations

from sentinelrca.llm.offline_analyzer import OfflineStructuralAnalyzer
from sentinelrca.llm.patch_validation import validate_proposed_patch
from sentinelrca.models.package import RemediationProposal
from sentinelrca.orchestrator.state import InvestigationState


def run_recommend(state: InvestigationState) -> None:
    assert state.playbook is not None and state.detection is not None and state.diagnosis is not None
    state.emit("recommend", "stage_enter", "Starting Stage 4: Recommend Remediation")

    analyzer = OfflineStructuralAnalyzer()
    proposal: RemediationProposal | None = None

    if (
        state.llm.provider != "offline"
        and not state.detection.is_false_alarm
        and not state.diagnosis.honest_uncertainty.is_uncertain
    ):
        payload = {
            "failure_class": state.detection.failure_class,
            "first_affected_component": state.detection.first_affected_component,
            "root_cause": state.diagnosis.root_cause_summary,
            "playbook_patterns": [p.model_dump() for p in state.playbook.remediation_patterns],
            "fenced_evidence": state.ledger.format_for_llm(max_items=25),
        }
        llm_out = state.consult_model("recommend_remediation", payload)
        state.emit(
            "recommend",
            "llm_call",
            f"LLM recommend_remediation ({state.llm.provider}/{state.llm.usage.model}) → "
            + ("JSON received" if llm_out else "fallback to structural analyzer"),
        )
        if llm_out:
            try:
                # Hard-enforce Rule 2: never allow an LLM to mark applied=True
                llm_out["applied"] = False
                llm_out["label"] = "PROPOSED — NOT APPLIED"
                llm_out.setdefault("impacted_components", [state.detection.first_affected_component] + state.detection.downstream_impacted)
                proposal = RemediationProposal.model_validate(llm_out)
                # Strip any ungrounded evidence IDs from remediation citations
                valid_ids = {ev.evidence_id for ev in state.ledger.items if not ev.injection_flagged}
                proposal.supporting_evidence_ids = [
                    eid for eid in proposal.supporting_evidence_ids if eid in valid_ids
                ]
                if not proposal.supporting_evidence_ids:
                    raise ValueError("Proposal lacks evidence")
                proposal.risks = [
                    r for r in proposal.risks if r.description.strip() and r.mitigation.strip()
                ]
                proposal.validation_plan = [item for item in proposal.validation_plan if item.strip()]
                proposal.rollback_plan = [item for item in proposal.rollback_plan if item.strip()]
                if not proposal.risks or not proposal.validation_plan or not proposal.rollback_plan:
                    raise ValueError("Proposal lacks required risks, validation_plan, or rollback_plan")
                if not proposal.justification.strip():
                    proposal.justification = (
                        f"Targets the verified root cause in {state.detection.first_affected_component} "
                        "with the smallest reversible change."
                    )
                if not proposal.alternative_rejected.strip():
                    proposal.alternative_rejected = (
                        "Rejected broader infrastructure resizing or unvalidated hotfixes that expand blast radius."
                    )
                if not proposal.expected_downtime.strip():
                    proposal.expected_downtime = "None expected (staged validation before rollout)."
                # Redact any secrets that might appear inside LLM-suggested diff
                if proposal.minimal_diff:
                    proposal.minimal_diff, _ = state.redactor.redact_text(proposal.minimal_diff)
                    proposal.minimal_diff = validate_proposed_patch(state.bundle, proposal.target_file, proposal.minimal_diff)
                else:
                    known_files = (
                        set(state.bundle.repo_files)
                        | {c.file_path for c in state.bundle.changes if c.file_path}
                        | {cfg.path for cfg in state.bundle.configs if cfg.path}
                        | {f for commit in state.bundle.git_commits for f in commit.files_changed if f}
                    )
                    known_repos = {
                        r for r in [
                            state.bundle.metadata.repository,
                            *(c.repository for c in state.bundle.changes),
                            *(commit.repository for commit in state.bundle.git_commits),
                        ]
                        if r
                    }
                    if proposal.target_file and proposal.target_file not in known_files:
                        state.emit(
                            "recommend",
                            "verification_check",
                            f"Cleared ungrounded target_file '{proposal.target_file}' from model proposal.",
                        )
                        proposal.target_file = None
                    if proposal.target_repository and proposal.target_repository not in known_repos:
                        state.emit(
                            "recommend",
                            "verification_check",
                            f"Cleared ungrounded target_repository '{proposal.target_repository}' from model proposal.",
                        )
                        proposal.target_repository = None
            except ValueError:
                state.emit("recommend", "verification_check", "Model proposal lacked usable support. Using a playbook recommendation.")
                proposal = None

    if proposal is None:
        proposal = analyzer.propose_remediation(
            bundle=state.bundle,
            playbook=state.playbook,
            ledger=state.ledger,
            first_component=state.detection.first_affected_component,
            downstream_impacted=state.detection.downstream_impacted,
            is_false_alarm=state.detection.is_false_alarm,
            is_uncertain=state.diagnosis.honest_uncertainty.is_uncertain,
            missing_evidence=state.diagnosis.honest_uncertainty.missing_evidence,
        )

    if proposal.minimal_diff:
        try:
            proposal.minimal_diff = validate_proposed_patch(state.bundle, proposal.target_file, proposal.minimal_diff)
        except ValueError as exc:
            proposal.minimal_diff = None
            proposal.patch_strategy = "manual_action"
            proposal.title = f"Verify the proposed change in {proposal.target_file or state.detection.first_affected_component}"
            proposal.change_description = (
                "Obtain the current target file and have its owner prepare and validate the change in staging. "
                "A patch preview was withheld because it failed validation."
            )
            state.emit("recommend", "verification_check", "Withheld patch preview: " + str(exc))

    # Double-enforce non-applied invariant
    proposal.applied = False
    proposal.label = "PROPOSED — NOT APPLIED"
    state.remediation = proposal

    state.emit(
        "recommend",
        "stage_exit",
        f"Prepared remediation proposal ({proposal.fix_type}): {proposal.title} [NOT APPLIED]",
        {"fix_type": proposal.fix_type, "applied": False, "target_file": proposal.target_file},
    )
