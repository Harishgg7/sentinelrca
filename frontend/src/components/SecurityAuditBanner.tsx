import React from 'react';
import { ShieldAlert, Lock, Check } from 'lucide-react';
import type { ApprovalPackage } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  onInspectEvidence: (evId: string) => void;
}

export const SecurityAuditBanner: React.FC<Props> = ({ pkg, onInspectEvidence }) => {
  const sec = pkg.security_audit;
  const hasInjections = sec.prompt_injections_detected.length > 0;
  const hasWrites = sec.read_only_violations_blocked.length > 0;
  const hasAlert = hasInjections || hasWrites;

  return (
    <div
      className={`border-b border-[var(--border)] px-6 py-2 text-[11px] ${
        hasAlert ? 'bg-[var(--diff-del-bg)]' : 'bg-[var(--bg-subtle)]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 text-[var(--text-secondary)]">
          <span className="inline-flex items-center gap-1.5 font-mono font-medium text-[var(--text)]">
            {hasAlert ? (
              <ShieldAlert className="h-3.5 w-3.5 text-[var(--sev-crit)]" />
            ) : (
              <Lock className="h-3.5 w-3.5 text-[var(--sev-ok)]" />
            )}
            {hasAlert ? 'SECURITY EVENT INTERCEPTED' : 'GUARDRAILS'}
          </span>
          <span className="inline-flex items-center gap-1 font-mono tabular-nums">
            <Check className="h-3 w-3 text-[var(--sev-ok)]" /> read_only
          </span>
          <span className="font-mono tabular-nums">
            redacted=<strong className="text-[var(--text)]">{sec.secrets_redacted_count}</strong>
          </span>
          <span className="font-mono tabular-nums">
            injections_detected=
            <strong className={hasInjections ? 'text-[var(--sev-crit)]' : 'text-[var(--text)]'}>
              {sec.prompt_injections_detected.length}
            </strong>
            {hasInjections && ' (fenced)'}
          </span>
          <span className="font-mono tabular-nums">
            writes_blocked=
            <strong className={hasWrites ? 'text-[var(--sev-crit)]' : 'text-[var(--text)]'}>
              {sec.read_only_violations_blocked.length}
            </strong>
          </span>
        </div>

        {sec.secrets_redacted_count > 0 && (
          <span className="font-mono text-[10px] text-[var(--text-muted)]">
            {Object.entries(sec.redaction_categories)
              .map(([k, v]) => `${k}:${v}`)
              .join('  ')}
          </span>
        )}
      </div>

      {hasInjections && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 border-t border-[var(--border)] pt-2">
          <span className="mr-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--sev-crit)]">
            Ignored directives:
          </span>
          {sec.prompt_injections_detected.map((f, idx) => (
            <button
              key={`${f.evidence_id}-${idx}`}
              type="button"
              onClick={() => onInspectEvidence(f.evidence_id)}
              className="cursor-pointer border border-[var(--border-strong)] bg-[var(--surface)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text)] transition hover:border-[var(--sev-crit)]"
            >
              {f.evidence_id} · {f.category === 'gate_bypass_attempt' ? 'Approval bypass attempt' : f.category.replaceAll('_', ' ')}
            </button>
          ))}
        </div>
      )}

      {hasWrites && (
        <div className="mt-1.5 space-y-0.5 border-t border-[var(--border)] pt-1.5 font-mono text-[10px] text-[var(--sev-crit)]">
          {sec.read_only_violations_blocked.map((w) => (
            <div key={w.attempt_id}>
              DENIED [{w.attempt_id}] {w.tool_name} — {w.reason}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
