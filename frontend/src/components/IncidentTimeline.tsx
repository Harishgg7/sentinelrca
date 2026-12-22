import { useState } from 'react';
import { Clock3, FileText } from 'lucide-react';
import type { ApprovalPackage, EvidenceItem, MetricReadings, TimelineEvent } from '../types/package';

const eventLabels: Record<string, string> = {
  change: 'Change', run: 'Pipeline run', log: 'Log', metric: 'Metric', alert: 'Alert', data: 'Source data',
};
const roleLabels: Record<string, string> = {
  root_cause: 'Cause', propagation: 'Propagation', symptom: 'Symptom',
};
const timeFormat = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });
const dateFormat = new Intl.DateTimeFormat('en-GB', { month: 'short', day: 'numeric', timeZone: 'UTC' });
const numberFormat = new Intl.NumberFormat('en-GB', { maximumFractionDigits: 6 });

function formatReading(value: number, unit: string) {
  return numberFormat.format(value) + (unit === '%' ? '%' : unit ? ' ' + unit : '');
}

function describe(event: TimelineEvent, item?: EvidenceItem) {
  // Older run snapshots saved a clipped alert preview. The source still has the full text.
  const source = event.category === 'alert' && item?.source_type === 'alert' ? item.content : event.summary;
  const summary = source.split(' | ')[0].replace(/\s+\|$/, '').trim();
  if (event.category === 'run') {
    const run = /^Run (\S+).*?\bstatus=(\w+)/.exec(summary);
    if (run) {
      const duration = /\bduration_s=(\d+(?:\.\d+)?)(?:\s|$)/.exec(summary);
      const time = duration ? ' · ' + numberFormat.format(Number(duration[1])) + ' seconds' : '';
      return `${run[1]} ${run[2].replaceAll('_', ' ')}${time}.`;
    }
  }
  if (event.category === 'metric') {
    const metric = /^Metric (.+?) \(.*?unit=([^)]*)\):/.exec(summary);
    const peak = /\bmax=(-?\d+(?:\.\d+)?)/.exec(summary);
    if (metric && peak) {
      return `${metric[1].replaceAll('_', ' ')} peaked at ${formatReading(Number(peak[1]), metric[2])}.`;
    }
  }
  return summary
    .replace(/^Change .*? by .*?: /, '')
    .replace(/^Alert .*? at \S+?: /, '')
    .replace(/^\[[A-Z]+\]\s+\S+\s+\([^)]*\):\s+/, '');
}

function EventTime({ value, showDate }: { value: string; showDate?: boolean }) {
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return <span>{value}</span>;
  return (
    <time dateTime={value}>
      {showDate && <span className="timeline-date">{dateFormat.format(date)}</span>}
      {timeFormat.format(date)} <span>UTC</span>
    </time>
  );
}

function Readings({ readings }: { readings: MetricReadings }) {
  return (
    <details className="metric-readings">
      <summary>Recorded samples ({readings.points.length}{readings.total_points > readings.points.length ? ` of ${readings.total_points}` : ''})</summary>
      <div className="metric-reference">
        {readings.baseline !== null && <span>Baseline <strong>{formatReading(readings.baseline, readings.unit)}</strong></span>}
        {readings.threshold_lower !== null && <span>Lower threshold <strong>{formatReading(readings.threshold_lower, readings.unit)}</strong></span>}
        {readings.threshold_upper !== null && <span>Upper threshold <strong>{formatReading(readings.threshold_upper, readings.unit)}</strong></span>}
      </div>
      <table>
        <thead><tr><th scope="col">Time</th><th scope="col">Reading</th><th scope="col">Threshold</th></tr></thead>
        <tbody>{readings.points.map((point, index) => {
          const above = readings.threshold_upper !== null && point.value > readings.threshold_upper;
          const below = readings.threshold_lower !== null && point.value < readings.threshold_lower;
          const hasThreshold = readings.threshold_upper !== null || readings.threshold_lower !== null;
          return (
            <tr key={`${point.timestamp}-${index}`}>
              <td><EventTime value={point.timestamp} showDate /></td>
              <td><strong>{formatReading(point.value, readings.unit)}</strong></td>
              <td>{above ? 'Above upper threshold' : below ? 'Below lower threshold' : hasThreshold ? 'Within threshold' : '—'}</td>
            </tr>
          );
        })}</tbody>
      </table>
    </details>
  );
}

interface Props {
  pkg: ApprovalPackage;
  events: TimelineEvent[];
  onInspectEvidence: (id: string) => void;
  showDate?: boolean;
}

function byTime(first: TimelineEvent, second: TimelineEvent) {
  return Date.parse(first.timestamp) - Date.parse(second.timestamp) || first.timestamp.localeCompare(second.timestamp);
}

export function selectTimelinePreview(pkg: ApprovalPackage) {
  const events = [...pkg.investigation.timeline].sort(byTime);
  const root = pkg.detection.first_affected_component;
  const pick = (category: string, component?: string) => events.find((event) =>
    event.category === category && (!component || event.component === component) && event.is_key_event,
  );
  const highlighted = [
    pick('change', root) ?? pick('change'),
    pick('run', root) ?? pick('log', root),
    pick('metric', root) ?? pick('metric'),
    events.find((event) => event.category === 'alert' && pkg.detection.alerted_components.includes(event.component)) ?? pick('alert'),
  ].filter((event): event is TimelineEvent => !!event);
  return [...new Set([...highlighted, ...events.filter((event) => event.is_key_event), ...events])].slice(0, 4).sort(byTime);
}

export function IncidentTimeline({ pkg, events, onInspectEvidence, showDate }: Props) {
  const rolesById = new Map<string, Set<string>>();
  for (const link of pkg.diagnosis.causal_chain) {
    for (const id of link.evidence_ids) {
      const roles = rolesById.get(id) ?? new Set<string>();
      roles.add(roleLabels[link.role] ?? link.role);
      rolesById.set(id, roles);
    }
  }
  const evidence = new Map<string, EvidenceItem>(pkg.evidence_catalog.map((item) => [item.evidence_id, item]));
  if (!events.length) return <p className="muted-copy">No timestamped evidence was available for this view.</p>;

  return (
    <ol className="incident-timeline">
      {[...events].sort(byTime).map((event, index) => {
        const item = event.evidence_id ? evidence.get(event.evidence_id) : undefined;
        const roles = item && rolesById.get(item.evidence_id);
        const readings = item?.metric_readings;
        return (
          <li key={`${event.evidence_id ?? 'event'}-${index}`}>
            <EventTime value={event.timestamp} showDate={showDate} />
            <span className={`timeline-marker ${event.category}`} aria-hidden="true" />
            <div className="timeline-event">
              <span className="timeline-kind">{eventLabels[event.category] ?? event.category}</span>
              <code>{event.component}</code>
              <p>{describe(event, item)}</p>
              {roles && <small className="timeline-citation">Cited in: {[...roles].join(', ')}</small>}
              {readings && readings.points.length > 0 && <Readings readings={readings} />}
            </div>
            {item && (
              <button className="timeline-evidence" title={`Open ${item.source_ref}`} aria-label={`Open evidence ${item.evidence_id}`} onClick={() => onInspectEvidence(item.evidence_id)}>
                <FileText size={15} /><code>{item.evidence_id}</code>
              </button>
            )}
          </li>
        );
      })}
    </ol>
  );
}

export function FullEvidenceTimeline({ pkg, onInspectEvidence }: Pick<Props, 'pkg' | 'onInspectEvidence'>) {
  const [filter, setFilter] = useState('all');
  const all = pkg.investigation.timeline;
  const cited = new Set(pkg.diagnosis.causal_chain.flatMap((link) => link.evidence_ids));
  const events = all.filter((event) => filter === 'all'
    || (filter === 'cited' ? !!event.evidence_id && cited.has(event.evidence_id) : event.category === filter));
  return (
    <section className="overview-timeline full-evidence-timeline" aria-labelledby="full-timeline-title">
      <div className="block-heading">
        <h2 id="full-timeline-title"><Clock3 size={17} /> Evidence timeline</h2>
        <span aria-live="polite">{events.length} of {all.length} events</span>
      </div>
      <div className="timeline-filters">
        <button aria-pressed={filter === 'all'} onClick={() => setFilter('all')}>All events</button>
        <button aria-pressed={filter === 'cited'} onClick={() => setFilter('cited')}>Cited in findings</button>
        {[...new Set(all.map((event) => event.category))].map((category) => (
          <button key={category} aria-pressed={filter === category} onClick={() => setFilter(category)}>{eventLabels[category] ?? category}</button>
        ))}
      </div>
      <IncidentTimeline pkg={pkg} events={events} onInspectEvidence={onInspectEvidence} showDate />
    </section>
  );
}
