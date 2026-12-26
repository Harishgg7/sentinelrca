import React, { useState } from 'react';
import { Download, ExternalLink, ShieldCheck, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type { ApprovalPackage, ReasoningTrace } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  trace: ReasoningTrace | null;
  onInspectEvidence: (evId: string) => void;
}

function downloadJson(data: unknown, filename: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const UsageReproCard: React.FC<Props> = ({ pkg, trace, onInspectEvidence }) => {
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagError, setDiagError] = useState('');
  const u = pkg.usage_summary;
  const r = pkg.reproducibility;
  const sec = pkg.security_audit;
  const gate = pkg.human_gate;
  const chainValid = gate.chain_valid !== false;
  const hasSecAlert = sec.prompt_injections_detected.length > 0 || sec.read_only_violations_blocked.length > 0 || !chainValid;

  async function handleExportDiagnosis() {
    setDiagBusy(true);
    setDiagError('');
    try {
      const diag = await api.getDiagnosis(pkg.incident_id, pkg.run_id);
      downloadJson(diag, `${pkg.incident_id}_${pkg.run_id}_diagnosis.json`);
    } catch (err) {
      setDiagError((err as Error).message);
    } finally {
      setDiagBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Exports */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={diagBusy}
          onClick={() => void handleExportDiagnosis()}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[12px] font-medium hover:border-[var(--text)] disabled:opacity-50"
        >
          <Download className="h-3.5 w-3.5" /> {diagBusy ? 'Exporting…' : 'Level 01 (diagnosis.json)'}
        </button>
        <button
          type="button"
          onClick={() => downloadJson(pkg, `${pkg.incident_id}_${pkg.run_id}_approval_package.json`)}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[12px] font-medium hover:border-[var(--text)]"
        >
          <Download className="h-3.5 w-3.5" /> Level 02 (approval_package.json)
        </button>
        {trace && (
          <button
            type="button"
            onClick={() => downloadJson(trace, `${pkg.incident_id}_${pkg.run_id}_reasoning_trace.json`)}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[12px] font-medium hover:border-[var(--text)]"
          >
            <Download className="h-3.5 w-3.5" /> Export trace
          </button>
        )}
        <a
          href={`/api/incidents/${encodeURIComponent(pkg.incident_id)}/report.html?run_id=${encodeURIComponent(pkg.run_id)}`}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[12px] font-medium hover:border-[var(--text)]"
        >
          <ExternalLink className="h-3.5 w-3.5" /> Standalone HTML
        </a>
        {diagError && <span className="text-xs text-[var(--sev-crit)]">{diagError}</span>}
      </div>

      {/* Security Guardrails Audit */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5">
        <div className="flex items-center gap-2 text-[13px] font-semibold">
          {hasSecAlert ? (
            <ShieldAlert className="h-4 w-4 text-[var(--sev-crit)]" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-[var(--sev-ok)]" />
          )}
          Security &amp; Guardrails Audit
        </div>
        <div className="mt-3 grid gap-4 text-[12.5px] sm:grid-cols-4">
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">Secrets / PII masked</div>
            <div className="mt-0.5 font-mono text-lg font-semibold tabular-nums">{sec.secrets_redacted_count}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">Prompt injections detected &amp; fenced</div>
            <div className="mt-0.5 font-mono text-lg font-semibold tabular-nums">{sec.prompt_injections_detected.length}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">Write attempts blocked</div>
            <div className="mt-0.5 font-mono text-lg font-semibold tabular-nums">{sec.read_only_violations_blocked.length}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">Decision hash chain ({gate.decision_history.length})</div>
            <div className={`mt-0.5 font-mono text-sm font-semibold ${chainValid ? 'text-[var(--sev-ok)]' : 'text-[var(--sev-crit)]'}`}>
              {chainValid ? 'VERIFIED' : 'MISMATCH'}
            </div>
          </div>
        </div>
        {sec.prompt_injections_detected.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5 border-t border-[var(--border)] pt-3">
            {sec.prompt_injections_detected.map((f, i) => (
              <button
                key={`${f.evidence_id}-${i}`}
                type="button"
                onClick={() => onInspectEvidence(f.evidence_id)}
                className="cursor-pointer rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 font-mono text-[10.5px] hover:border-[var(--sev-crit)]"
              >
                {f.evidence_id} · {f.category === 'gate_bypass_attempt' ? 'Approval bypass attempt' : f.category.replaceAll('_', ' ')}
              </button>
            ))}
          </div>
        )}
        {sec.read_only_violations_blocked.length > 0 && (
          <div className="mt-3 space-y-1 border-t border-[var(--border)] pt-3 font-mono text-[11px] text-[var(--sev-crit)]">
            {sec.read_only_violations_blocked.map((w) => (
              <div key={w.attempt_id}>
                Blocked {w.tool_name} ({w.attempt_id}) — {w.reason}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Confidence Factors */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5">
        <div className="text-[13px] font-semibold">Confidence Breakdown</div>
        <div className="mt-3 grid gap-4 sm:grid-cols-4">
          {[
            ['Coverage', pkg.diagnosis.confidence_breakdown.evidence_coverage],
            ['Diversity', pkg.diagnosis.confidence_breakdown.source_diversity],
            ['Separation', pkg.diagnosis.confidence_breakdown.hypothesis_separation],
            ['Grounding', pkg.diagnosis.confidence_breakdown.verification_pass_rate],
          ].map(([label, val]) => {
            const p = Math.round(Number(val) * 100);
            return (
              <div key={String(label)}>
                <div className="flex justify-between text-[12px]">
                  <span className="text-[var(--text-muted)]">{label}</span>
                  <span className="font-mono tabular-nums">{p}%</span>
                </div>
                <div className="mt-1.5 h-1 rounded-full bg-[var(--border)]">
                  <div className="h-full rounded-full bg-[var(--text)]" style={{ width: `${p}%` }} />
                </div>
              </div>
            );
          })}
        </div>
        {pkg.diagnosis.confidence_breakdown.penalties.length > 0 && (
          <p className="mt-3 text-[12px] text-[var(--sev-high)]">
            {pkg.diagnosis.confidence_breakdown.penalties.join(' · ')}
          </p>
        )}
      </div>

      {/* Run Metadata, SLA, Usage & Reproducibility */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5">
        <div className="text-[13px] font-semibold">Run Metadata &amp; Reproducibility</div>
        <p className="mt-2 text-xs text-[var(--text-muted)]">
          {u.provider === 'offline'
            ? 'Deterministic replay uses local rules and read-only tools. No model requests are made.'
            : `Model-assisted run via ${u.provider}. See Activity for accepted findings and any local fallback.`}
        </p>
        <dl className="mt-3 grid gap-x-8 gap-y-2.5 text-[12.5px] sm:grid-cols-2">
          {[
            ['Package ID', pkg.package_id],
            ['Run ID', pkg.run_id],
            ['Severity rationale', pkg.detection.severity_justification],
            ['SLA impact', pkg.detection.sla_impact],
            ['Playbook', `${r.playbook_id}@${r.playbook_version}`],
            ['Provider / Model', `${u.provider} / ${u.model}`],
            ['Tokens / Tool calls', `${u.total_tokens} tokens · ${u.tool_calls} tools`],
            ['Model requests', `${u.llm_calls} completed / ${u.llm_attempts ?? u.llm_calls} attempted`],
            ['Duration', `${u.wall_clock_seconds}s / ${u.wall_clock_budget_seconds}s budget`],
            ['Temperature / Seed', `${r.temperature} / ${r.seed}`],
            ['Prompt SHA-256', r.prompt_bundle_sha256],
          ].map(([k, v]) => (
            <div key={k} className="border-b border-[var(--border)] pb-2">
              <dt className="text-[11px] text-[var(--text-muted)]">{k}</dt>
              <dd className="mt-0.5 font-mono text-[12px] text-[var(--text)]">{v}</dd>
            </div>
          ))}
        </dl>
      </div>

      {pkg.limitations && pkg.limitations.length > 0 && (
        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="text-[13px] font-semibold">Known Limitations</div>
          <ul className="mt-2.5 list-disc space-y-1.5 pl-5 text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
            {pkg.limitations.map((lim, idx) => (
              <li key={idx}>{lim}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
};
