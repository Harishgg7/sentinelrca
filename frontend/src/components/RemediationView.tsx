import React from 'react';
import { FileCode2 } from 'lucide-react';
import type { ApprovalPackage } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  onInspectEvidence: (evId: string) => void;
}

export const RemediationView: React.FC<Props> = ({ pkg, onInspectEvidence }) => {
  const rem = pkg.remediation;
  if (!rem) {
    return (
      <div className="border-l-2 border-[var(--border-strong)] bg-[var(--bg-subtle)] p-5 text-sm">
        <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text)]">
          Outcome 01 Scope — Stopped After Diagnosis
        </div>
        <p className="mt-1.5 text-xs text-[var(--text-secondary)]">
          This run used <code>--stop-after diagnose</code>. Switch the mode selector in the top bar to Outcome 02 and re-run to inspect the proposed non-applied remediation patch.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Crisp non-applied stamp bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border border-[var(--border)] border-l-2 border-l-[var(--sev-high)] bg-[var(--bg-subtle)] px-4 py-2.5 text-xs">
        <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-[var(--sev-high)]">
          {rem.label}
        </span>
        <span className="font-mono text-[11px] text-[var(--text-muted)]">
          {rem.fix_type.replaceAll('_', ' ')}
          {rem.patch_strategy ? ` · ${rem.patch_strategy.replaceAll('_', ' ')}` : ''}
        </span>
      </div>

      {/* Proposal overview */}
      <div>
        <h3 className="text-[15px] font-semibold text-[var(--text)]">{rem.title}</h3>
        <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">{rem.change_description}</p>
        <div className="mt-3 flex flex-wrap items-center gap-4 font-mono text-[11px] text-[var(--text-muted)]">
          <span className="inline-flex items-center gap-1.5">
            <FileCode2 className="h-3.5 w-3.5" /> {rem.target_repository || '—'}
          </span>
          <span>file: <span className="text-[var(--text)]">{rem.target_file || '—'}</span></span>
        </div>
      </div>

      {/* GitHub-grade unified diff */}
      {rem.minimal_diff && (
        <div className="overflow-hidden border border-[var(--border)] bg-[var(--code-bg)]">
          <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--bg-subtle)] px-3.5 py-2 font-mono text-[11px]">
            <span className="text-[var(--text)]">{rem.target_file || 'proposed.patch'}</span>
            <span className="text-[10px] uppercase tracking-wider text-[var(--sev-high)]">
              read-only patch preview
            </span>
          </div>
          <pre className="m-0 overflow-x-auto py-2 font-mono text-[12px] leading-[1.6]">
            {rem.minimal_diff.split('\n').map((line, idx) => {
              const isAdd = line.startsWith('+') && !line.startsWith('+++');
              const isDel = line.startsWith('-') && !line.startsWith('---');
              const isHdr = line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++');
              return (
                <div
                  key={idx}
                  className="flex px-3"
                  style={{
                    backgroundColor: isAdd ? 'var(--diff-add-bg)' : isDel ? 'var(--diff-del-bg)' : 'transparent',
                    color: isAdd
                      ? 'var(--diff-add-fg)'
                      : isDel
                      ? 'var(--diff-del-fg)'
                      : isHdr
                      ? 'var(--text-muted)'
                      : 'var(--text-secondary)',
                  }}
                >
                  <span className="mr-4 w-6 shrink-0 select-none text-right text-[10px] text-[var(--text-muted)] tabular-nums">
                    {idx + 1}
                  </span>
                  <span className="whitespace-pre">{line || ' '}</span>
                </div>
              );
            })}
          </pre>
        </div>
      )}

      {rem.supporting_evidence_ids.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 font-mono text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
            Grounded in:
          </span>
          {rem.supporting_evidence_ids.map((eid) => (
            <button
              key={eid}
              type="button"
              onClick={() => onInspectEvidence(eid)}
              className="cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text)] hover:border-[var(--text)]"
            >
              {eid}
            </button>
          ))}
        </div>
      )}

      {(rem.justification || rem.alternative_rejected || rem.expected_downtime) && (
        <dl className="grid gap-3 border border-[var(--border)] bg-[var(--surface)] p-4 text-[12.5px] md:grid-cols-3">
          <div>
            <dt className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
              Justification
            </dt>
            <dd className="mt-1.5 leading-snug text-[var(--text-secondary)]">{rem.justification || '—'}</dd>
          </div>
          <div>
            <dt className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
              Alternative rejected
            </dt>
            <dd className="mt-1.5 leading-snug text-[var(--text-secondary)]">{rem.alternative_rejected || '—'}</dd>
          </div>
          <div>
            <dt className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
              Expected downtime
            </dt>
            <dd className="mt-1.5 leading-snug text-[var(--text-secondary)]">{rem.expected_downtime || '—'}</dd>
          </div>
        </dl>
      )}

      {/* 2x2 matrix: Impact, Risks, Validation Approach, Rollback Considerations */}
      <div className="grid border border-[var(--border)] bg-[var(--surface)] md:grid-cols-2">
        <div className="border-b border-[var(--border)] p-4 md:border-r">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Impact
          </div>
          {rem.impact_assessment ? (
            <dl className="mt-2 space-y-2 text-[12.5px] leading-snug text-[var(--text-secondary)]">
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Blast radius &amp; scope
                </dt>
                <dd className="mt-0.5">{rem.impact_assessment.scope}</dd>
              </div>
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  SLA impact
                </dt>
                <dd className="mt-0.5">{rem.impact_assessment.sla_impact}</dd>
              </div>
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  Operational effect
                </dt>
                <dd className="mt-0.5">{rem.impact_assessment.operational_effect}</dd>
              </div>
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  If deferred / rejected
                </dt>
                <dd className="mt-0.5">{rem.impact_assessment.inaction_consequence}</dd>
              </div>
            </dl>
          ) : (
            <p className="mt-2 text-[12.5px] leading-snug text-[var(--text-secondary)]">
              {rem.expected_downtime || 'Scoped strictly to the impacted components below.'}
            </p>
          )}
          <div className="mt-3 border-t border-[var(--border)] pt-2 font-mono text-[10.5px] text-[var(--text-muted)]">
            Impacted: {rem.impacted_components.join(', ')}
          </div>
        </div>

        <div className="border-b border-[var(--border)] p-4">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Risks
          </div>
          <ul className="mt-2 space-y-2.5 text-[12.5px] leading-snug text-[var(--text-secondary)]">
            {rem.risks.map((risk, i) => (
              <li key={i} className="space-y-0.5">
                <div className="flex items-start gap-2">
                  <span className="font-mono text-[10px] font-semibold uppercase text-[var(--sev-high)]">
                    [{risk.likelihood} · {risk.impact || 'medium'} impact]
                  </span>
                  <span>{risk.description}</span>
                </div>
                <div className="pl-1 text-[11.5px] text-[var(--text-muted)]">
                  Mitigation: {risk.mitigation}
                </div>
              </li>
            ))}
          </ul>
        </div>

        <div className="border-b border-[var(--border)] p-4 md:border-b-0 md:border-r">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Validation Approach
          </div>
          <ul className="mt-2 space-y-1.5 text-[12.5px] leading-snug text-[var(--text-secondary)]">
            {rem.validation_plan.map((x, i) => (
              <li key={i} className="flex gap-2">
                <span className="font-mono text-[var(--text-muted)]">—</span>
                <span>{x}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="p-4">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Rollback Considerations
          </div>
          <ul className="mt-2 space-y-1.5 text-[12.5px] leading-snug text-[var(--text-secondary)]">
            {rem.rollback_plan.map((x, i) => (
              <li key={i} className="flex gap-2">
                <span className="font-mono text-[var(--text-muted)]">—</span>
                <span>{x}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
};
