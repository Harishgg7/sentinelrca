import { useEffect, useState } from 'react';
import { ArrowRight, GitCompareArrows } from 'lucide-react';
import { api } from '../api/client';
import type { ApprovalPackage, EvidenceItem, ReasoningTrace } from '../types/package';

interface Props {
  pkg: ApprovalPackage;
  trace: ReasoningTrace | null;
  onInspectEvidence: (item: EvidenceItem, runId: string) => void;
  onOpenReview: () => void;
}

interface EvidenceDelta {
  kind: 'New' | 'Updated' | 'Unavailable in this run';
  before?: EvidenceItem;
  after?: EvidenceItem;
}

function evidenceChanges(before: EvidenceItem[], after: EvidenceItem[]) {
  const key = (item: EvidenceItem) => JSON.stringify([item.source_type, item.source_ref]);
  const earlier = new Map(before.map((item) => [key(item), item]));
  const changes: EvidenceDelta[] = [];
  for (const item of after) {
    const original = earlier.get(key(item));
    earlier.delete(key(item));
    if (!original) {
      changes.push({ kind: 'New', after: item });
    } else if (item.sha256 !== original.sha256 || item.component !== original.component || item.timestamp !== original.timestamp
      || (item.metric_readings && original.metric_readings
        && JSON.stringify(item.metric_readings) !== JSON.stringify(original.metric_readings))) {
      changes.push({ kind: 'Updated', before: original, after: item });
    }
  }
  for (const original of earlier.values()) changes.push({ kind: 'Unavailable in this run', before: original });
  return changes;
}

const timeFormat = new Intl.DateTimeFormat('en-GB', {
  month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC',
});

function runTime(run: ApprovalPackage) {
  const date = new Date(run.generated_at);
  return Number.isNaN(date.valueOf()) ? run.generated_at : timeFormat.format(date) + ' UTC';
}

function ProposalSummary({ proposal }: { proposal: ApprovalPackage['remediation'] }) {
  if (!proposal) return <p>No proposal for this run.</p>;
  return (
    <>
      <strong>{proposal.title}</strong>
      <p>{proposal.change_description}</p>
      {proposal.target_file && <code>{proposal.target_file}</code>}
    </>
  );
}

function PatchPreview({ proposal, label }: { proposal: ApprovalPackage['remediation']; label: string }) {
  if (!proposal?.minimal_diff) return null;
  return (
    <details className="comparison-patch">
      <summary>{label}</summary>
      <pre>{proposal.minimal_diff}</pre>
    </details>
  );
}

function RunComparison({ baseline, pkg, trace, onInspectEvidence, onOpenReview }: Props & { baseline: ApprovalPackage }) {
  const delta = evidenceChanges(baseline.evidence_catalog, pkg.evidence_catalog);
  const previousProposal = baseline.remediation;
  const currentProposal = pkg.remediation;
  const proposalFields = (proposal: ApprovalPackage['remediation']) => {
    if (!proposal) return null;
    const { supporting_evidence_ids: _evidenceIds, ...contents } = proposal;
    return contents;
  };
  const proposalChanged = JSON.stringify(proposalFields(previousProposal)) !== JSON.stringify(proposalFields(currentProposal));
  const patchChanged = (previousProposal?.minimal_diff ?? null) !== (currentProposal?.minimal_diff ?? null);
  const findingChanged = baseline.summary.why_it_happened !== pkg.summary.why_it_happened
    || baseline.detection.first_affected_component !== pkg.detection.first_affected_component;
  const finding = (run: ApprovalPackage) => run.summary.why_it_happened.split(' | file=')[0].trim();
  const reviewerRequest = pkg.previous_run_diff?.human_feedback_applied
    ?? [...pkg.human_gate.decision_history].reverse().find((decision) =>
      decision.run_id === baseline.run_id && decision.action === 'request_more_investigation',
    )?.notes;
  const reviewerOutcome = pkg.previous_run_diff?.human_feedback_outcome;
  const toolChecks = trace?.events.filter((event) => event.event_type === 'tool_call').map((event) =>
    typeof event.details.tool_name === 'string' ? event.details.tool_name : event.summary,
  ) ?? [];
  const areas = new Set(pkg.investigation.sources_consulted);
  const beforeScore = Math.round(baseline.summary.confidence * 100);
  const afterScore = Math.round(pkg.summary.confidence * 100);
  const countLabel = (kind: EvidenceDelta['kind']) => delta.filter((entry) => entry.kind === kind).length;
  return (
    <div className="comparison">
      <div className="block-heading comparison-heading">
        <h2><GitCompareArrows size={18} /> Before and after</h2>
        <button className="inline-action" onClick={onOpenReview}>Review current run <ArrowRight size={14} /></button>
      </div>
      <div className="compare-pair compare-versions">
        {[{ label: 'Previous run', run: baseline }, { label: 'Current run', run: pkg }].map(({ label, run }) => (
          <div key={run.run_id}>
            <span className="compare-label">{label}</span>
            <code>{run.run_id}</code>
            <span>{runTime(run)}</span>
          </div>
        ))}
      </div>

      {reviewerRequest && (
        <div className="compare-request">
          <h3>Reviewer request</h3>
          <p>{reviewerRequest}</p>
          {reviewerOutcome && <p className="mt-1.5 font-medium text-[var(--text)]">{reviewerOutcome}</p>}
        </div>
      )}

      <section className="comparison-section" aria-labelledby="comparison-finding">
        <div className="block-heading"><h3 id="comparison-finding">Diagnosis</h3><span>{findingChanged ? 'Finding updated' : 'Finding unchanged'}</span></div>
        {findingChanged ? <div className="compare-pair">
          <p>{finding(baseline)}<br /><code>{baseline.detection.first_affected_component}</code></p>
          <p>{finding(pkg)}<br /><code>{pkg.detection.first_affected_component}</code></p>
        </div> : <p>{finding(pkg)}</p>}
        <p className="comparison-confidence">Confidence <strong>{beforeScore === afterScore ? `${afterScore} / 100 · unchanged` : `${beforeScore} → ${afterScore} / 100`}</strong></p>
      </section>

      <section className="comparison-section" aria-labelledby="comparison-proposal">
        <div className="block-heading">
          <h3 id="comparison-proposal">Recommendation</h3>
          <span>{proposalChanged ? patchChanged ? 'Patch changed' : 'Recommendation updated' : 'Unchanged'}</span>
        </div>
        {proposalChanged ? <div className="compare-pair">
          <div><span className="compare-label">Previous</span><ProposalSummary proposal={previousProposal} />{patchChanged && <PatchPreview proposal={previousProposal} label="Previous patch" />}</div>
          <div><span className="compare-label">Current</span><ProposalSummary proposal={currentProposal} />{patchChanged && <PatchPreview proposal={currentProposal} label="Current patch" />}</div>
        </div> : <ProposalSummary proposal={currentProposal} />}
        {previousProposal && currentProposal && (
          JSON.stringify(previousProposal.impact_assessment ?? null) !== JSON.stringify(currentProposal.impact_assessment ?? null)
        ) && (
          <details className="comparison-patch">
            <summary>Impact changed</summary>
            <div className="compare-pair">
              {[previousProposal, currentProposal].map((proposal, index) => (
                <div key={index}>
                  <span className="compare-label">{index === 0 ? 'Previous' : 'Current'}</span>
                  {proposal.impact_assessment ? (
                    <ul>
                      <li><strong>Scope:</strong> {proposal.impact_assessment.scope}</li>
                      <li><strong>SLA impact:</strong> {proposal.impact_assessment.sla_impact}</li>
                      <li><strong>Operational effect:</strong> {proposal.impact_assessment.operational_effect}</li>
                      <li><strong>If deferred:</strong> {proposal.impact_assessment.inaction_consequence}</li>
                    </ul>
                  ) : (
                    <p>None recorded.</p>
                  )}
                </div>
              ))}
            </div>
          </details>
        )}
        {previousProposal && currentProposal && (
          ([['Risk', 'risks'], ['Validation', 'validation_plan'], ['Rollback', 'rollback_plan'], ['Impacted components', 'impacted_components']] as const)
            .filter(([,key]) => JSON.stringify(previousProposal[key]) !== JSON.stringify(currentProposal[key]))
            .map(([label,key]) => (
              <details key={key} className="comparison-patch">
                <summary>{label} changed</summary>
                <div className="compare-pair">
                  {[previousProposal, currentProposal].map((proposal, index) => (
                    <div key={index}>
                      <span className="compare-label">{index === 0 ? 'Previous' : 'Current'}</span>
                      {proposal[key].length ? (
                        <ul>
                          {proposal[key].map((item, itemIndex) => (
                            <li key={itemIndex}>
                              {typeof item === 'string'
                                ? item
                                : `[${item.likelihood.toUpperCase()}] ${item.description} — Mitigation: ${item.mitigation}`}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p>None recorded.</p>
                      )}
                    </div>
                  ))}
                </div>
              </details>
            ))
        )}
        {proposalChanged && !patchChanged && <PatchPreview proposal={currentProposal} label="Patch (unchanged)" />}
      </section>

      <section className="comparison-section" aria-labelledby="comparison-evidence">
        <div className="block-heading"><h3 id="comparison-evidence">Evidence reviewed</h3></div>
        {!!areas.size && <p>Sources checked: {[...areas].map((source) => source.replaceAll('_', ' ')).join(', ')}.</p>}
        {!!toolChecks.length && <details className="comparison-checks"><summary>Tool checks ({toolChecks.length})</summary>
          <ul>{[...new Set(toolChecks)].map((check) => <li key={check}>{check.replaceAll('_', ' ')}</li>)}</ul>
        </details>}
        {delta.length ? (
          <details className="comparison-evidence" open={delta.length <= 6}>
            <summary>{countLabel('New')} new · {countLabel('Updated')} updated · {countLabel('Unavailable in this run')} unavailable</summary>
            <ul>{delta.map(({ kind, before, after }) => {
              const item = after ?? before!;
              return <li key={JSON.stringify([item.source_type, item.source_ref])}>
                <div><strong>{kind}</strong><span>{item.source_type.replaceAll('_', ' ')} · <code>{item.source_ref}</code></span></div>
                <div className="compare-evidence-actions">
                  {before && <button className="evidence-link" onClick={() => onInspectEvidence(before, baseline.run_id)}>Before {before.evidence_id}</button>}
                  {after && <button className="evidence-link" onClick={() => onInspectEvidence(after, pkg.run_id)}>After {after.evidence_id}</button>}
                </div>
              </li>;
            })}</ul>
          </details>
        ) : <p>The two runs retrieved the same evidence records.</p>}
      </section>
    </div>
  );
}

export function ReviewComparison(props: Props) {
  const { pkg } = props;
  const previousId = pkg.previous_run_diff?.previous_run_id;
  const [baseline, setBaseline] = useState<ApprovalPackage | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!previousId) return;
    const controller = new AbortController();
    api.getPackage(pkg.incident_id, previousId, controller.signal).then((result) => {
      if (!controller.signal.aborted) setBaseline(result);
    }).catch((failure: Error) => {
      if (!controller.signal.aborted) setError(failure.message);
    });
    return () => controller.abort();
  }, [pkg.incident_id, previousId]);

  if (error) return <p role="alert" className="message error">Previous run unavailable. {error}</p>;
  if (!previousId) return <p className="muted-copy">A comparison needs two completed runs.</p>;
  if (!baseline) return <p className="muted-copy" role="status">Loading previous run…</p>;
  return <RunComparison {...props} baseline={baseline} />;
}
