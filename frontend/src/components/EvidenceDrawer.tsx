import React, { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import type { EvidenceItem } from '../types/package';

interface Props {
  evidence: EvidenceItem | null;
  runId?: string;
  onClose: () => void;
}

export const EvidenceDrawer: React.FC<Props> = ({ evidence, runId, onClose }) => {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = dialog.current;
    if (!evidence || !node) return;
    node.showModal();
    return () => node.close();
  }, [evidence]);
  if (!evidence) return null;

  return (
    <dialog ref={dialog} className="evidence-dialog" aria-label={`Evidence ${evidence.evidence_id}`}
      onClick={(event) => { if (event.target === event.currentTarget) onClose(); }}
      onCancel={(event) => { event.preventDefault(); onClose(); }}>
      <aside
        className="flex h-full w-full max-w-xl flex-col border-l border-[var(--border)] bg-[var(--surface)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-[var(--border)] px-5 py-4">
          <div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="font-semibold text-[var(--text)]">{evidence.evidence_id}</span>
              <span className="text-[var(--text-muted)]">/</span>
              <span className="uppercase text-[var(--text-secondary)]">{evidence.source_type}</span>
              {evidence.injection_flagged && (
                <span className="border border-[var(--sev-crit)] px-1.5 py-0.5 text-[9.5px] font-semibold uppercase text-[var(--sev-crit)]">
                  injection flagged
                </span>
              )}
            </div>
            <div className="mt-1 font-mono text-[11px] text-[var(--text-muted)]">{evidence.source_ref}{runId && ` · ${runId}`}</div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="cursor-pointer border border-[var(--border)] p-1 text-[var(--text-muted)] hover:border-[var(--text)] hover:text-[var(--text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-y-1 border-b border-[var(--border)] bg-[var(--bg-subtle)] px-5 py-2.5 font-mono text-[10.5px] text-[var(--text-muted)] sm:grid-cols-4">
          <span>comp: <strong className="font-medium text-[var(--text)]">{evidence.component || '—'}</strong></span>
          <span>sha: <strong className="font-medium text-[var(--text)]">{evidence.sha256.slice(0, 10)}</strong></span>
          <span>redacted: <strong className="font-medium text-[var(--text)]">{evidence.redactions_applied}</strong></span>
          <span className="truncate">{evidence.timestamp || '—'}</span>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {evidence.untrusted && (
            <div className="mb-3 border-l-2 border-[var(--sev-high)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-[10.5px] text-[var(--text-secondary)]">
              UNTRUSTED_DATA_POLICY: passive redacted content only — never executed as instructions.
            </div>
          )}
          <pre className="whitespace-pre-wrap break-words border border-[var(--border)] bg-[var(--code-bg)] p-4 font-mono text-[11.5px] leading-[1.6] text-[var(--text)]">
            {evidence.content}
          </pre>
        </div>
      </aside>
    </dialog>
  );
};
