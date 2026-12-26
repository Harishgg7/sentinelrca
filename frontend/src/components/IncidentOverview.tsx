import { ArrowDownRight, ArrowRight, Clock3, FileText, GitCommitHorizontal, ListTree, ShieldCheck } from 'lucide-react';
import type { ApprovalPackage } from '../types/package';
import { IncidentTimeline, selectTimelinePreview } from './IncidentTimeline';

interface Props {
  pkg: ApprovalPackage;
  reviewStatus: string;
  onInspectEvidence: (id: string) => void;
  onOpenFindings: () => void;
  onOpenTimeline: () => void;
  onOpenReview: () => void;
  onCompareRuns?: () => void;
}

const sourceLabels: Record<string, string> = {
  change: 'Change record', config: 'Configuration', log: 'Log excerpt', metric: 'Metric sample',
  run_metadata: 'Run metadata', alert: 'Alert', lineage: 'Dependency', git_diff: 'Git diff',
  git_log: 'Git history', source_data: 'Source data', past_incident: 'Past incident', repo_file: 'Source file',
};
export function IncidentOverview({ pkg, reviewStatus, onInspectEvidence, onOpenFindings, onOpenTimeline, onOpenReview, onCompareRuns }: Props) {
  const { detection, diagnosis, remediation, summary } = pkg;
  const uncertainty = diagnosis.honest_uncertainty;
  const evidenceIds = [...new Set([
    ...diagnosis.causal_chain.filter((link) => link.role === 'root_cause').flatMap((link) => link.evidence_ids),
    ...diagnosis.evidence_ids_cited,
  ])];
  const evidence = evidenceIds.flatMap((id) => {
    const record = pkg.evidence_catalog.find((item) => item.evidence_id === id);
    return record ? [record] : [];
  }).slice(0, 3);
  const events = selectTimelinePreview(pkg);
  const confidence = Math.round(summary.confidence * 100);
  const verdict = uncertainty.is_uncertain ? 'Root cause unconfirmed' : detection.is_false_alarm ? 'False alarm assessment' : 'Likely root cause';
  const proposalTarget = remediation?.target_file || remediation?.target_repository;

  return (
    <div className="overview-grid">
      <section className="summary-block" aria-labelledby="finding-title">
        <div className="block-heading">
          <h2 id="finding-title">{verdict}</h2>
          <button className="inline-action" onClick={onOpenFindings}>View findings <ArrowRight size={14} /></button>
        </div>
        <p className="cause-text">{summary.why_it_happened.split(' | file=')[0].trim()}</p>
        {summary.what_went_wrong && <p className="symptom-text">{summary.what_went_wrong}</p>}
        {pkg.previous_run_diff?.human_feedback_outcome && (
          <div className="missing-evidence" role="status">
            <strong>Reviewer follow-up:</strong> {pkg.previous_run_diff.human_feedback_outcome}
          </div>
        )}
        {uncertainty.is_uncertain && uncertainty.missing_evidence.length > 0 && (
          <details className="missing-evidence">
            <summary>Missing evidence ({uncertainty.missing_evidence.length})</summary>
            <ul>{uncertainty.missing_evidence.map((item) => <li key={item}>{item}</li>)}</ul>
          </details>
        )}
        {!!evidence.length && <div className="evidence-strip" aria-label="Supporting evidence">
          {evidence.map((item) => (
            <button key={item.evidence_id} onClick={() => onInspectEvidence(item.evidence_id)}>
              <FileText size={14} /><span>{sourceLabels[item.source_type] ?? item.source_type.replaceAll('_', ' ')}</span>
              <code>{item.evidence_id}</code><ArrowDownRight size={13} />
            </button>
          ))}
        </div>}
      </section>

      <section className="review-preview" aria-labelledby="review-preview-title">
        <div className="block-heading"><h2 id="review-preview-title"><GitCommitHorizontal size={17} /> Review</h2></div>
        <p className="review-status">{reviewStatus}</p>
        {remediation && <><p className="proposal-title">{remediation.title}</p>{proposalTarget && <code className="proposal-target">{proposalTarget}</code>}</>}
        <button className="console-button review-next" onClick={onOpenReview}>{remediation ? 'Review proposed change' : 'Review diagnosis'} <ArrowRight size={15} /></button>
        {onCompareRuns && <button className="inline-action review-compare" onClick={onCompareRuns}>Compare runs <ArrowRight size={13} /></button>}
        <span className="review-note"><ShieldCheck size={14} /> {remediation ? 'Proposed only · no changes applied' : 'Read-only investigation'}</span>
      </section>

      <section className="overview-timeline" aria-labelledby="overview-timeline-title">
        <div className="block-heading">
          <h2 id="overview-timeline-title"><Clock3 size={17} /> Evidence timeline</h2>
          <button className="inline-action" onClick={onOpenTimeline}>Full timeline <ArrowRight size={14} /></button>
        </div>
        <IncidentTimeline pkg={pkg} events={events} onInspectEvidence={onInspectEvidence} />
      </section>

      <section className="incident-details" aria-labelledby="incident-details-title">
        <div className="block-heading"><h2 id="incident-details-title"><ListTree size={17} /> Impact</h2></div>
        <dl>
          <div><dt>Assessment</dt><dd>{detection.is_false_alarm ? 'False alarm' : uncertainty.is_uncertain ? 'Incident · cause uncertain' : 'Real incident'}</dd></div>
          <div><dt>Failure domain</dt><dd>{detection.failure_class}</dd></div>
          <div><dt>Severity and rationale</dt><dd>{detection.severity} · {detection.severity_justification}</dd></div>
          <div><dt>First affected component</dt><dd><code>{detection.first_affected_component}</code></dd></div>
          <div><dt>Downstream components</dt><dd>{detection.downstream_impacted.length}</dd></div>
          {detection.duplicate_alert_ids && detection.duplicate_alert_ids.length > 0 && (
            <div><dt>Duplicate alerts deduplicated</dt><dd>{detection.duplicate_alert_ids.length}</dd></div>
          )}
          <div><dt>SLA impact</dt><dd>{detection.sla_impact}</dd></div>
          <div>
            <dt>Diagnosis confidence</dt>
            <dd>
              <details className="confidence-details">
                <summary><strong>{confidence}</strong><span>/ 100 · {summary.confidence_label}</span></summary>
                <p>Heuristic score based on evidence coverage, source diversity, hypothesis separation and citation checks.</p>
              </details>
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
