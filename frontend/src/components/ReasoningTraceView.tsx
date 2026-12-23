import React, { useState } from 'react';
import { CornerDownRight } from 'lucide-react';
import type { ApprovalPackage, ReasoningTrace } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  trace: ReasoningTrace | null;
  onInspectEvidence: (evId: string) => void;
}

export const ReasoningTraceView: React.FC<Props> = ({ pkg, trace, onInspectEvidence }) => {
  const [filter, setFilter] = useState<'all' | 'tools' | 'loops' | 'security'>('all');
  const events = trace?.events || [];
  const filtered = events.filter((ev) => {
    if (filter === 'tools') return ['tool_selected', 'tool_call', 'tool_blocked'].includes(ev.event_type);
    if (filter === 'loops') return ev.event_type === 'loop_recorded';
    if (filter === 'security') return ev.event_type === 'security_flag' || ev.event_type === 'tool_blocked';
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Recorded feedback loops */}
      {pkg.investigation.loop_history.length > 0 && (
        <div>
          <div className="mb-2 font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--sev-high)]">
            Recorded Feedback Loops ({pkg.investigation.loop_history.length})
          </div>
          <div className="divide-y divide-[var(--border)] border border-[var(--border)] border-l-2 border-l-[var(--sev-high)] bg-[var(--bg-subtle)]">
            {pkg.investigation.loop_history.map((lp) => (
              <div key={lp.loop_id} className="px-4 py-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text)]">
                    <CornerDownRight className="h-3.5 w-3.5 text-[var(--sev-high)]" />
                    loop #{lp.iteration}: {lp.from_stage} → {lp.to_stage}
                  </span>
                  <span className="text-[10.5px] text-[var(--text-muted)]">{lp.trigger}</span>
                </div>
                <p className="mt-1 text-[var(--text-secondary)]">{lp.reason}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Hypotheses ledger */}
      <div>
        <div className="mb-2 font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
          Hypotheses Evaluated ({pkg.investigation.hypotheses.length})
        </div>
        <div className="divide-y divide-[var(--border)] border border-[var(--border)] bg-[var(--surface)]">
          {[...pkg.investigation.hypotheses].sort((a, b) => b.score - a.score).map((h) => {
            const statusColor =
              h.status === 'confirmed'
                ? 'var(--sev-ok)'
                : h.status === 'inconclusive'
                ? 'var(--sev-high)'
                : 'var(--text-muted)';
            return (
              <div key={h.hypothesis_id} className="flex flex-col gap-1.5 px-4 py-3 text-xs sm:flex-row sm:items-start sm:gap-4">
                <div className="flex w-44 shrink-0 flex-col gap-0.5 font-mono">
                  <span className="font-semibold text-[var(--text)]">{h.hypothesis_id}</span>
                  <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: statusColor }}>
                    {h.status === 'confirmed' ? 'Supported' : h.status} · {Math.round(h.score * 100)}%
                  </span>
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-[12.5px] text-[var(--text)]">{h.statement}</div>
                  <div className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">{h.rationale}</div>
                  {h.refuting_evidence_ids.length > 0 && <div>Contradicting evidence {h.refuting_evidence_ids.map((id) =>
                    <button key={id} className="evidence-link" onClick={() => onInspectEvidence(id)}>{id}</button>,
                  )}</div>}
                  {h.supporting_evidence_ids.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {h.supporting_evidence_ids.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => onInspectEvidence(eid)}
                          className="cursor-pointer font-mono text-[10.5px] text-[var(--text-muted)] underline decoration-[var(--border-strong)] underline-offset-2 hover:text-[var(--text)]"
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Terminal-grade reasoning trace log */}
      <div>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Execution Trace ({filtered.length}/{events.length})
          </span>
          <div className="flex border border-[var(--border)] font-mono text-[10.5px]">
            {(['all', 'tools', 'loops', 'security'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFilter(f)}
                className={`cursor-pointer px-2.5 py-1 capitalize transition ${
                  filter === f
                    ? 'bg-[var(--btn-primary-bg)] font-medium text-[var(--btn-primary-fg)]'
                    : 'bg-[var(--surface)] text-[var(--text-muted)] hover:text-[var(--text)]'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
        </div>

        <div className="max-h-[420px] divide-y divide-[var(--border)] overflow-y-auto border border-[var(--border)] bg-[var(--code-bg)] font-mono text-[11.5px]">
          {filtered.map((ev) => {
            const isLoop = ev.event_type === 'loop_recorded';
            const isSec = ev.event_type === 'security_flag' || ev.event_type === 'tool_blocked';
            return (
              <div
                key={ev.event_id}
                className={`flex items-baseline gap-3 px-3.5 py-1.5 ${
                  isSec
                    ? 'border-l-2 border-l-[var(--sev-crit)] bg-[var(--diff-del-bg)]'
                    : isLoop
                    ? 'border-l-2 border-l-[var(--sev-high)] bg-[var(--bg-subtle)]'
                    : ''
                }`}
              >
                <span className="w-14 shrink-0 text-[10.5px] text-[var(--text-muted)] tabular-nums">{ev.event_id}</span>
                <span className="w-28 shrink-0 truncate text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                  {ev.stage}
                </span>
                <span
                  className={`w-36 shrink-0 truncate text-[10.5px] ${
                    isSec ? 'text-[var(--sev-crit)]' : isLoop ? 'text-[var(--sev-high)]' : 'text-[var(--text-secondary)]'
                  }`}
                >
                  {ev.event_type}
                </span>
                <span className="min-w-0 flex-1 break-words font-sans text-[12px] text-[var(--text-secondary)]">
                  {ev.summary}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
