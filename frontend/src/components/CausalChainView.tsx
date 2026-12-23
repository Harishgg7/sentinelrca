import React from 'react';
import { Check, AlertCircle } from 'lucide-react';
import type { ApprovalPackage } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  onInspectEvidence: (evId: string) => void;
}

const roleTag: Record<string, { label: string; color: string }> = {
  root_cause: { label: 'Root cause', color: 'var(--sev-crit)' },
  propagation: { label: 'Propagation', color: 'var(--sev-high)' },
  symptom: { label: 'Symptom', color: 'var(--sev-med)' },
};

export const CausalChainView: React.FC<Props> = ({ pkg, onInspectEvidence }) => {
  const { diagnosis } = pkg;
  const evMap = new Map(pkg.evidence_catalog.map((e) => [e.evidence_id, e]));

  return (
    <div className="space-y-6">
      <h2 className="section-title">Causal chain</h2>
      <div className="divide-y divide-[var(--border)] rounded-lg border border-[var(--border)] bg-[var(--surface)]">
        {diagnosis.causal_chain.map((link) => {
          const tag = roleTag[link.role] || roleTag.propagation;
          return (
            <div key={link.step} className="flex flex-col gap-3 p-5 sm:flex-row sm:gap-6">
              <div className="w-40 shrink-0">
                <div className="flex items-center gap-2 text-[12px] font-semibold" style={{ color: tag.color }}>
                  <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: tag.color }} />
                  {tag.label}
                </div>
                <div className="mt-1 font-mono text-[11.5px] text-[var(--text-muted)]">
                  {link.component}
                </div>
              </div>

              <div className="min-w-0 flex-1 space-y-3">
                <p className="text-[13.5px] leading-[1.6] text-[var(--text-secondary)]">
                  {link.description}
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  {link.evidence_ids.map((eid) => {
                    const ev = evMap.get(eid);
                    return (
                      <button
                        key={eid}
                        type="button"
                        onClick={() => onInspectEvidence(eid)}
                        className="cursor-pointer rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] transition hover:border-[var(--text)] hover:text-[var(--text)]"
                      >
                        {eid}
                        {ev && <span className="ml-1.5 text-[var(--text-muted)]">{ev.source_type}</span>}
                      </button>
                    );
                  })}
                  <span
                    className={`ml-auto inline-flex items-center gap-1 text-[11px] ${
                      link.verified ? 'text-[var(--sev-ok)]' : 'text-[var(--sev-high)]'
                    }`}
                  >
                    {link.verified ? <Check className="h-3 w-3" /> : <AlertCircle className="h-3 w-3" />}
                    {link.verified ? 'Citation checked' : 'Needs corroboration'}
                  </span>
                </div>
              </div>
            </div>
          );
        })}
      </div>
      {pkg.investigation.hypotheses.length > 0 && (
        <div className="hypotheses">
          <h2 className="section-title">Hypotheses</h2>
          {[...pkg.investigation.hypotheses].sort((a, b) => b.score - a.score).map((hypothesis) => (
            <details key={hypothesis.hypothesis_id}>
              <summary>{hypothesis.statement} <span>{hypothesis.status === 'confirmed' ? 'Supported' : hypothesis.status}</span></summary>
              <p>{hypothesis.rationale}</p>
              {hypothesis.supporting_evidence_ids.map((id) => <button key={id} className="evidence-link" onClick={() => onInspectEvidence(id)}>{id}</button>)}
              {hypothesis.refuting_evidence_ids.length > 0
                ? <div>Contradicting evidence {hypothesis.refuting_evidence_ids.map((id) => <button key={id} className="evidence-link" onClick={() => onInspectEvidence(id)}>{id}</button>)}</div>
                : <p>No contradicting evidence was retrieved.</p>}
            </details>
          ))}
        </div>
      )}
    </div>
  );
};
