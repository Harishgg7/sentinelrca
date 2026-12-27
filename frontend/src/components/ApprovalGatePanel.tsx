import { useState } from 'react';
import type { ApprovalPackage, HumanAction } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  busy: boolean;
  onDecide: (action: HumanAction, reviewer: string, notes: string) => Promise<void>;
}

const labels: Record<HumanAction, string> = {
  approve: 'Approve proposal',
  reject: 'Reject',
  request_more_investigation: 'Send back',
};

const statusMap: Record<HumanAction, string> = {
  approve: 'APPROVED_NOT_APPLIED',
  reject: 'REJECTED',
  request_more_investigation: 'MORE_INVESTIGATION_REQUESTED',
};

export function ApprovalGatePanel({ pkg, busy, onDecide }: Props) {
  const [reviewer, setReviewer] = useState('');
  const [notes, setNotes] = useState('');
  const [action, setAction] = useState<HumanAction | ''>('');
  const latest = pkg.human_gate.latest_decision;
  const isEscalation = pkg.remediation?.fix_type === 'escalate';
  const canApprove =
    !!pkg.remediation &&
    !pkg.detection.is_false_alarm &&
    !isEscalation &&
    pkg.human_gate.allowed_actions.includes('approve');
  const history = pkg.human_gate.decision_history;
  const chainValid = pkg.human_gate.chain_valid !== false;
  const currentStatus = latest ? statusMap[latest.action] : pkg.status;
  return (
    <section className="review-panel" aria-labelledby="review-title">
      <div className="review-heading">
        <div><h2 id="review-title">Review this run</h2><code>{pkg.run_id}</code></div>
        <code>{currentStatus}</code>
      </div>
      <p>Decisions are recorded externally. SentinelRCA is strictly read-only and has not applied any change.</p>
      {pkg.human_gate.invalidation_reason && (
        <div className="mt-3 rounded border border-[var(--sev-crit)] bg-[var(--bg-subtle)] px-3 py-2 text-xs text-[var(--sev-crit)]">
          <strong>Previous approval invalidated:</strong> {pkg.human_gate.invalidation_reason}
        </div>
      )}
      {isEscalation && (
        <p className="muted-sm">
          This escalation asks to gather missing telemetry or route for specialist review rather than proposing a fix, so Approve is unavailable. Choose Reject or Send back.
        </p>
      )}
      {latest && (
        <div className="mt-3 rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-1 font-mono">
            <strong className="text-[var(--text)]">{statusMap[latest.action]}</strong>
            <span className={chainValid ? 'text-[var(--sev-ok)]' : 'text-[var(--sev-crit)]'}>
              {chainValid ? 'audit chain verified' : 'audit chain mismatch'}
            </span>
          </div>
          <div className="mt-1 text-[var(--text-secondary)]">
            Reviewer: <strong>{latest.reviewer}</strong> · <code>applied: false</code>
            {latest.entry_hash && <> · hash <code>{latest.entry_hash.slice(0, 12)}</code></>}
          </div>
          {latest.package_id && latest.remediation_digest && (
            <div className="mt-1 break-all text-[var(--text-secondary)]">
              Package <code>{latest.package_id}</code> · Proposal digest <code>{latest.remediation_digest}</code>
            </div>
          )}
        </div>
      )}
      <form onSubmit={(event) => {
        event.preventDefault();
        if (action && reviewer.trim() && (action !== 'request_more_investigation' || notes.trim())) {
          void onDecide(action, reviewer.trim(), notes.trim());
        }
      }}>
        <label>Decision<select required value={action} disabled={busy} onChange={(event) => setAction(event.target.value as HumanAction | '')}>
          <option value="">Select decision</option>
          {canApprove && <option value="approve">{labels.approve}</option>}
          <option value="reject">{labels.reject}</option>
          <option value="request_more_investigation">{labels.request_more_investigation}</option>
        </select></label>
        <label>Reviewer<input required maxLength={120} value={reviewer} onChange={(event) => setReviewer(event.target.value)} disabled={busy} /></label>
        <label>{action === 'request_more_investigation' ? 'What should the investigation check?' : 'Review note'}
          <textarea rows={2} maxLength={2000} value={notes} onChange={(event) => setNotes(event.target.value)} required={action === 'request_more_investigation'} disabled={busy} />
        </label>
        <button className="console-button primary" disabled={busy || !action || !reviewer.trim() || (action === 'request_more_investigation' && !notes.trim())}>Record decision</button>
      </form>
      {history.length > 0 && <details className="decision-history"><summary>Decision history ({history.length})</summary>
        <ul>{[...history].reverse().map((decision) => <li key={decision.decision_id}>
          <strong>{statusMap[decision.action]}</strong> · {decision.reviewer} · <code>{decision.run_id}</code> · <span>not applied</span>
          {decision.entry_hash && <> · <code>{decision.entry_hash.slice(0, 10)}</code></>}
          {decision.notes && <p>{decision.notes}</p>}
        </li>)}</ul>
      </details>}
    </section>
  );
}
