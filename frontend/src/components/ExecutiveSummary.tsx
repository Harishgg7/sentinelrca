import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { ApprovalPackage, HumanAction } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  onJumpToDetails: () => void;
  onInspectEvidence: (evId: string) => void;
}

const sevColor: Record<string, string> = {
  SEV1: 'var(--sev-crit)',
  SEV2: 'var(--sev-high)',
  SEV3: 'var(--sev-med)',
  SEV4: 'var(--text-muted)',
  INFO: 'var(--sev-ok)',
};

const decisionLabels: Record<HumanAction, string> = {
  approve: 'Proposal approved',
  reject: 'Review rejected',
  request_more_investigation: 'More evidence requested',
};

export const ExecutiveSummary: React.FC<Props> = ({ pkg, onJumpToDetails, onInspectEvidence }) => {
  const pct = Math.round(pkg.summary.confidence * 100);
  const confColor = pct >= 78 ? 'var(--sev-ok)' : pct >= 55 ? 'var(--sev-high)' : 'var(--sev-crit)';
  const sec = pkg.security_audit;
  const latestDecision = pkg.human_gate.latest_decision;
  const uncertainty = pkg.diagnosis.honest_uncertainty;
  const hasSecEvents =
    sec.prompt_injections_detected.length > 0 ||
    sec.read_only_violations_blocked.length > 0 ||
    sec.secrets_redacted_count > 0;

  return (
    <section className="space-y-8">
      {/* Quiet, airy hero */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--text-muted)]">
          <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: sevColor[pkg.detection.severity] }}>
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: sevColor[pkg.detection.severity] }} />
            {pkg.detection.severity}
          </span>
          <span>·</span>
          <span>{pkg.incident_id}</span>
          <span>·</span>
          <span>{pkg.detection.failure_class}</span>
          {pkg.outcome_level === 'outcome_01' && (
            <>
              <span>·</span>
              <span>Outcome 01</span>
            </>
          )}
        </div>

        <h1 className="text-[28px] font-semibold leading-[1.2] tracking-[-0.025em] text-[var(--text)]">
          {pkg.title}
        </h1>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pt-1 text-[13px] text-[var(--text-secondary)]">
          <div className="flex items-center gap-2.5">
            <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[var(--border)]">
              <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: confColor }} />
            </div>
            <span className="font-mono text-[12px] font-semibold tabular-nums text-[var(--text)]">
              {pct}%
            </span>
            <span className="text-[12px] text-[var(--text-muted)]">
              {pkg.summary.confidence_label} confidence
            </span>
          </div>

          <span className="text-[var(--border-strong)]">|</span>

          <span className="text-[12px] text-[var(--text-muted)]">
            {latestDecision
              ? `${decisionLabels[latestDecision.action]} (not applied)`
              : pkg.detection.is_false_alarm
              ? 'Closed as false alarm'
              : pkg.status === 'DIAGNOSIS_COMPLETE'
              ? 'Diagnosis complete'
              : 'Awaiting human approval'}
          </span>

          {pkg.investigation.loop_history.length > 0 && (
            <span className="font-mono text-[11px] text-[var(--sev-high)]">
              {pkg.investigation.loop_history.length} investigation loop(s)
            </span>
          )}

          {hasSecEvents && (
            <button
              type="button"
              onClick={onJumpToDetails}
              className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] font-medium text-[var(--sev-high)] hover:underline"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              {[
                sec.prompt_injections_detected.length
                  ? `${sec.prompt_injections_detected.length} injection(s) detected & fenced`
                  : null,
                sec.secrets_redacted_count ? `${sec.secrets_redacted_count} secret(s) masked` : null,
                sec.read_only_violations_blocked.length
                  ? `${sec.read_only_violations_blocked.length} write(s) blocked`
                  : null,
              ]
                .filter(Boolean)
                .join(' · ')}
            </button>
          )}
        </div>
      </div>

      {/* Only show banners when genuinely actionable */}
      {uncertainty.is_uncertain && (
        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-5 py-4">
          <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--sev-high)]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            {uncertainty.reason || 'Not enough evidence for a high-confidence answer'}
          </div>
          {uncertainty.missing_evidence.length > 0 && (
            <ul className="mt-2 space-y-1 text-[13px] text-[var(--text-secondary)]">
              {uncertainty.missing_evidence.slice(0, 4).map((m, i) => (
                <li key={i}>• {m}</li>
              ))}
            </ul>
          )}
          {uncertainty.recommended_next_checks.length > 0 && (
            <div className="mt-3 border-t border-[var(--border)] pt-2.5">
              <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-[var(--text-muted)]">
                Recommended next checks
              </div>
              <ul className="mt-1 space-y-1 text-[12.5px] text-[var(--text-secondary)]">
                {uncertainty.recommended_next_checks.slice(0, 4).map((check, i) => (
                  <li key={i}>• {check}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {pkg.detection.is_false_alarm && (
        <div className="flex items-start gap-2.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-5 py-3.5 text-[13px] text-[var(--text-secondary)]">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--sev-ok)]" />
          <span>{pkg.detection.false_alarm_reason}</span>
        </div>
      )}

      {sec.prompt_injections_detected.length > 0 && (
        <div className="rounded-lg border border-[var(--sev-crit)]/40 bg-[var(--diff-del-bg)] px-5 py-3.5">
          <div className="text-[12.5px] font-semibold text-[var(--sev-crit)]">
            Untrusted data tried to redirect the agent — all directives were ignored
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {sec.prompt_injections_detected.slice(0, 6).map((f, i) => (
              <button
                key={`${f.evidence_id}-${i}`}
                type="button"
                onClick={() => onInspectEvidence(f.evidence_id)}
                className="cursor-pointer rounded border border-[var(--border-strong)] bg-[var(--surface)] px-2 py-0.5 font-mono text-[10.5px] text-[var(--text)] hover:border-[var(--sev-crit)]"
              >
                {f.evidence_id} · {f.category === 'gate_bypass_attempt' ? 'Approval bypass attempt' : f.category.replaceAll('_', ' ')}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Compact run-to-run delta banner after re-investigation */}
      {pkg.previous_run_diff && (pkg.previous_run_diff.confidence_delta !== 0 || pkg.previous_run_diff.human_feedback_applied || pkg.previous_run_diff.new_evidence_count > 0) && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-4 py-2 font-mono text-[11px] text-[var(--text-secondary)]">
          <span className="font-semibold text-[var(--text)]">vs previous run</span>
          <span>
            conf {pkg.previous_run_diff.confidence_delta >= 0 ? '+' : ''}
            {Math.round(pkg.previous_run_diff.confidence_delta * 100)}%
          </span>
          <span>new evidence: +{pkg.previous_run_diff.new_evidence_count}</span>
          <span>loops: {pkg.previous_run_diff.current_loops}</span>
          {pkg.previous_run_diff.human_feedback_applied && (
            <span className="font-sans text-[var(--text-muted)]">
              note: “{pkg.previous_run_diff.human_feedback_applied}”
            </span>
          )}
        </div>
      )}

      {/* Roomy 2x2 Summary Grid (readable in 15 seconds) */}
      <div className="grid gap-px overflow-hidden rounded-lg border border-[var(--border)] bg-[var(--border)] sm:grid-cols-2">
        {[
          { label: 'What broke', value: pkg.summary.what_went_wrong },
          { label: 'Where', value: pkg.summary.where_it_happened },
          { label: 'Why', value: pkg.summary.why_it_happened },
          { label: 'Recommended fix', value: pkg.summary.recommended_action },
        ].map((item) => (
          <div key={item.label} className="bg-[var(--surface)] p-5">
            <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-[var(--text-muted)]">
              {item.label}
            </div>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-[var(--text-secondary)]">
              {item.value}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
};
