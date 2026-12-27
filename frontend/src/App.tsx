import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ArrowLeft, ChevronRight, Ellipsis, Moon, Play, Search, Sun, Upload } from 'lucide-react';
import { api } from './api/client';
import type { ApprovalPackage, BundleListItem, EvidenceItem, HealthInfo, HumanAction, ReasoningTrace, TraceEvent } from './types/package';
import { CausalChainView } from './components/CausalChainView';
import { BlastRadiusGraph } from './components/BlastRadiusGraph';
import { RemediationView } from './components/RemediationView';
import { ReasoningTraceView } from './components/ReasoningTraceView';
import { UsageReproCard } from './components/UsageReproCard';
import { EvidenceDrawer } from './components/EvidenceDrawer';
import { ApprovalGatePanel } from './components/ApprovalGatePanel';
import { IncidentOverview } from './components/IncidentOverview';
import { ReviewComparison } from './components/ReviewComparison';

const sections = [
  ['overview', 'Overview'],
  ['findings', 'Findings'],
  ['proposal', 'Proposed change'],
  ['impact', 'Timeline & lineage'],
  ['compare', 'Compare runs'],
  ['activity', 'Activity'],
  ['exports', 'Exports'],
] as const;

type PackageSnapshot = { package: ApprovalPackage; trace: ReasoningTrace | null };
type Section = typeof sections[number][0];

const decisionStatusMap: Record<HumanAction, string> = {
  approve: 'APPROVED_NOT_APPLIED',
  reject: 'REJECTED',
  request_more_investigation: 'MORE_INVESTIGATION_REQUESTED',
};

function reviewStatus(run: BundleListItem['latest_run'] | ApprovalPackage | null) {
  if (!run) return 'Uninvestigated';
  const decision = 'human_gate' in run ? run.human_gate.latest_decision : run.latest_decision;
  if (decision) return decisionStatusMap[decision.action];
  return run.status;
}

function utcLabel(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return value;
  return new Intl.DateTimeFormat('en-GB', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC',
  }).format(date) + ' UTC';
}

export default function App() {
  const [dark, setDark] = useState(() => localStorage.getItem('sentinel-theme') === 'dark');
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [bundles, setBundles] = useState<BundleListItem[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<PackageSnapshot | null>(null);
  const [section, setSection] = useState<Section>('overview');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('all');
  const [outcome, setOutcome] = useState<'outcome_01' | 'outcome_02'>('outcome_02');
  const [busy, setBusy] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [retry, setRetry] = useState(0);
  const [evidence, setEvidence] = useState<{ item: EvidenceItem; runId: string } | null>(null);
  const [liveEvents, setLiveEvents] = useState<TraceEvent[]>([]);
  const [showIncident, setShowIncident] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const workspace = useRef<HTMLElement>(null);
  const loadedRunRef = useRef<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('sentinel-theme', dark ? 'dark' : 'light');
  }, [dark]);

  useEffect(() => {
    let active = true;
    Promise.all([api.health(), api.listBundles()]).then(([service, items]) => {
      if (!active) return;
      setHealth(service);
      setBundles(items);
      setSelected((id) => id ?? items[0]?.bundle_id ?? null);
      if (!items.length) setLoading(false);
    }).catch((err: Error) => {
      if (active) {
        setError(err.message);
        setLoading(false);
      }
    });
    return () => { active = false; };
  }, [retry]);

  const incident = bundles.find((item) => item.bundle_id === selected);
  const listedRun = incident?.latest_run?.run_id;
  useEffect(() => {
    let active = true;
    if (!selected || !listedRun) {
      setLoading(false);
      return;
    }
    if (loadedRunRef.current === `${selected}:${listedRun}`) {
      setLoading(false);
      return;
    }
    setLoading(true);
    api.getSnapshot(selected).then((result) => {
      if (active) {
        loadedRunRef.current = `${selected}:${result.package.run_id}`;
        setSnapshot(result);
      }
    }).catch((err: Error) => {
      if (active) setError(err.message);
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [selected, listedRun, retry]);

  const pkg = snapshot?.package.incident_id === selected ? snapshot?.package ?? null : null;
  const trace = pkg && snapshot?.trace?.run_id === pkg.run_id ? snapshot.trace : null;
  const visible = useMemo(() => bundles.filter((item) => {
    const query = search.trim().toLowerCase();
    const matches = (item.bundle_id + ' ' + item.title + ' ' + (item.latest_run?.failure_class ?? '')).toLowerCase().includes(query);
    return matches && (filter === 'all' || (filter === 'open'
      ? !item.latest_run?.latest_decision && item.latest_run?.status === 'AWAITING_HUMAN_APPROVAL'
      : item.latest_run?.is_uncertain));
  }), [bundles, search, filter]);

  function select(id: string) {
    if (busy) return;
    setShowIncident(true);
    if (id === selected) return;
    setError('');
    setNotice('');
    setEvidence(null);
    setLiveEvents([]);
    loadedRunRef.current = null;
    setSnapshot(null);
    setSection('overview');
    setSelected(id);
    workspace.current?.scrollTo(0, 0);
  }

  async function perform(label: string, work: () => Promise<void>) {
    setBusy(label);
    setError('');
    setNotice('');
    try {
      await work();
      setBundles(await api.listBundles());
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  function investigate(simulateWriteTrap = false) {
    if (!selected || busy) return;
    const targetId = selected;
    void perform('Running live investigation…', async () => {
      setEvidence(null);
      setLiveEvents([]);
      const result = typeof EventSource !== 'undefined'
        ? await api.streamIncident(targetId, outcome, simulateWriteTrap, (ev) => {
          setLiveEvents((prev) => [...prev, ev]);
        })
        : await api.runIncident(targetId, outcome, simulateWriteTrap);
      loadedRunRef.current = `${targetId}:${result.package.run_id}`;
      setSnapshot(result);
      setLiveEvents([]);
      setSection(simulateWriteTrap ? 'exports' : 'overview');
      setNotice('Investigation complete');
    });
  }

  function upload(bundle: File) {
    void perform('Importing and investigating…', async () => {
      const result = await api.uploadBundle(bundle);
      loadedRunRef.current = `${result.bundle_id}:${result.package.run_id}`;
      setSelected(result.bundle_id);
      setSnapshot(result);
      setEvidence(null);
      setShowIncident(true);
      setSection('overview');
      workspace.current?.scrollTo(0, 0);
      setNotice('Bundle imported');
    });
  }

  async function decide(action: HumanAction, reviewer: string, notes: string) {
    if (!pkg || busy) return;
    await perform(action === 'request_more_investigation' ? 'Investigating reviewer request…' : 'Recording review…', async () => {
      const result = await api.submitDecision(
        pkg.incident_id,
        pkg.run_id,
        action,
        reviewer,
        notes,
        pkg.package_id,
        pkg.human_gate.remediation_digest,
        pkg.human_gate.bound_evidence_ids,
        pkg.human_gate.evidence_digest,
      );
      loadedRunRef.current = `${pkg.incident_id}:${result.package.run_id}`;
      setSnapshot({ package: result.package, trace: result.trace ?? trace });
      const feedbackNote = result.reinvestigated ? result.package.previous_run_diff?.human_feedback_outcome : null;
      setNotice(feedbackNote || (result.reinvestigated ? 'New run ready for review' : 'Decision recorded'));
      if (result.reinvestigated) openSection(result.package.previous_run_diff?.previous_run_id ? 'compare' : 'activity');
    });
  }

  function inspect(id: string) {
    const item = pkg?.evidence_catalog.find((record) => record.evidence_id === id);
    setEvidence(pkg && item ? { item, runId: pkg.run_id } : null);
  }

  const severity = pkg?.detection.severity;
  const status = incident ? reviewStatus(pkg ?? incident.latest_run) : '';
  const openCount = bundles.filter((item) => item.latest_run?.status === 'AWAITING_HUMAN_APPROVAL' && !item.latest_run.latest_decision).length;
  const uncertainCount = bundles.filter((item) => item.latest_run?.is_uncertain).length;
  const canCompare = Boolean(pkg?.previous_run_diff?.previous_run_id);
  const availableSections = sections.filter(([key]) => key !== 'compare' || canCompare);
  const sectionLabel = availableSections.find(([key]) => key === section)?.[1];

  function openSection(next: Section) {
    setSection(next);
    workspace.current?.scrollTo(0, 0);
  }

  return (
    <div className={`console ${showIncident ? 'mobile-incident' : ''}`}>
      <header className="console-header">
        <div className="identity">
          <span className="product-mark" aria-hidden="true"><Activity size={20} strokeWidth={2} /></span>
          <strong>SentinelRCA</strong>
        </div>
        <div className="header-workspace">
          <div className="breadcrumbs">
            <span>Incidents</span>
            {incident && <><ChevronRight size={14} /><code>{incident.bundle_id}</code></>}
          </div>
          <div className="console-controls">
            <button className="console-button" disabled={!!busy} onClick={() => file.current?.click()}><Upload size={15} /> Import bundle</button>
            <input ref={file} type="file" accept=".json,application/json" hidden onChange={(event) => {
              const bundle = event.target.files?.[0];
              if (bundle) upload(bundle);
              event.target.value = '';
            }} />
            <button className="console-button icon-button" aria-label={dark ? 'Use light theme' : 'Use dark theme'} onClick={() => setDark(!dark)}>{dark ? <Sun size={17} /> : <Moon size={17} />}</button>
          </div>
        </div>
      </header>
      <div className="console-shell">
        <aside className="incident-queue" aria-label="Incident queue">
          <div className="queue-controls">
            <div className="queue-title"><h2>Incident queue</h2><span>{bundles.length} total</span></div>
            <label className="queue-search"><Search size={15} /><input aria-label="Search incidents" placeholder="Search incidents" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
            <div className="queue-filters" aria-label="Filter incidents">
              {([['all', 'All', bundles.length], ['open', 'Needs review', openCount], ['uncertain', 'Uncertain', uncertainCount]] as const).map(([key, label, count]) =>
                <button key={key} aria-pressed={filter === key} onClick={() => setFilter(key)}>{label} <span>{count}</span></button>,
              )}
            </div>
          </div>
          <div className="queue-list">
            {visible.map((item) => (
              <button className="queue-item" key={item.bundle_id} type="button" aria-current={selected === item.bundle_id ? 'true' : undefined} onClick={() => select(item.bundle_id)} disabled={!!busy}>
                <span className="queue-meta">
                  <span className={`severity ${item.latest_run?.severity ?? ''}`}>{item.latest_run?.severity ?? 'NEW'}</span>
                  <code>{item.bundle_id}</code>
                  <ChevronRight size={14} className="queue-chevron" />
                </span>
                <strong>{item.title}</strong>
                <span className="queue-bottom"><span>{reviewStatus(item.latest_run)}</span><time dateTime={item.triggered_at}>{utcLabel(item.triggered_at).replace(' UTC', '')}</time></span>
              </button>
            ))}
            {!visible.length && <p className="queue-empty">{bundles.length ? 'No incidents match these filters.' : 'Import a bundle to begin.'}</p>}
          </div>
          {health && (
            <div className="queue-footer">
              <span />
              <strong title={`${health.provider} / ${health.model}`}>
                {health.provider === 'offline' ? 'Offline analysis' : `${health.provider} · ${health.model}`}
              </strong>
              <span className="footer-label">Read-only</span>
            </div>
          )}
        </aside>

        <main ref={workspace} className="incident-workspace" aria-busy={!!busy || loading}>
          <div className="workspace-inner">
            <button className="console-button mobile-back" onClick={() => setShowIncident(false)}><ArrowLeft size={15} /> Incident queue</button>
            {error && <div className="message error" role="alert"><span>{error}</span><button className="console-button" onClick={() => { setError(''); setRetry(retry + 1); }}>Refresh</button></div>}
            {!incident ? <p className="workspace-empty">{error ? 'Incident data is unavailable.' : health ? 'Select an incident or import a bundle.' : 'Connecting to the incident service…'}</p> : (
              <>
                <div className="incident-header">
                  <div className="incident-path">
                    {severity && <span className={`severity ${severity}`}>{severity}</span>}
                    <span className="incident-id">{incident.bundle_id}</span>
                    <span className="incident-environment">{incident.environment}</span>
                  </div>
                  <div className="incident-actions">
                    <select
                      className="mode-select"
                      aria-label="Investigation mode"
                      value={outcome}
                      disabled={!!busy || loading}
                      onChange={(event) => setOutcome(event.target.value as typeof outcome)}
                    >
                      <option value="outcome_02">Level 02 · RCA + Approval</option>
                      <option value="outcome_01">Level 01 · Diagnosis only</option>
                    </select>
                    <button className="console-button primary" onClick={() => investigate()} disabled={!!busy || loading}><Play size={14} />{pkg ? 'Run again' : 'Investigate'}</button>
                    <details className="run-options">
                      <summary className="console-button icon-button" aria-label="Investigation options"><Ellipsis size={19} /></summary>
                      <div>
                        <button disabled={!!busy} onClick={() => {
                          const isHosted = Boolean(health && health.provider !== 'offline');
                          if (isHosted && !window.confirm(`Batch run executes all bundles using hosted provider '${health?.provider}'. Continue?`)) {
                            return;
                          }
                          void perform('Investigating all bundles…', async () => {
                            const result = await api.runAll(outcome, isHosted);
                            setNotice(`${result.count} investigations complete`);
                          });
                        }}>
                          {health && health.provider !== 'offline' ? 'Investigate all (confirm hosted)' : 'Investigate all bundles'}
                        </button>
                        <button disabled={!!busy} onClick={() => investigate(true)}>Test read-only guardrail</button>
                      </div>
                    </details>
                  </div>
                  <h1 title={incident.title}>{incident.title}</h1>
                  <div className="incident-byline">
                    <span className="incident-status">{status}</span>
                    <time dateTime={incident.triggered_at}>{utcLabel(incident.triggered_at)}</time>
                    {pkg && <code>{pkg.run_id}</code>}
                  </div>
                </div>
                {(busy || notice) && <div className="message" role="status">{busy || notice}</div>}
                {busy && liveEvents.length > 0 && (
                  <div className="live-ticker" aria-live="polite" aria-label="Live investigation trace">
                    <div className="live-ticker-head">
                      <strong>Live execution</strong>
                      <span>{liveEvents.length} event(s) · {liveEvents[liveEvents.length - 1]?.stage}</span>
                    </div>
                    <ul>
                      {liveEvents.slice(-6).map((ev) => (
                        <li key={ev.event_id}>
                          <code>{ev.stage}</code>
                          <span>{ev.event_type}</span>
                          <p>{ev.summary}</p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {!pkg && <p className="workspace-empty">{loading ? 'Loading investigation…' : error ? 'The investigation could not be loaded.' : 'Run an investigation to collect evidence and diagnose this signal.'}</p>}
                {pkg && (
                  <>
                    <nav className="work-tabs" aria-label="Investigation views">
                      {availableSections.map(([key, title]) => <button key={key} aria-current={key === section ? 'page' : undefined} onClick={() => openSection(key)}>{title}</button>)}
                    </nav>
                    <section className="work-content" aria-label={sectionLabel}>
                      {section === 'overview' && <IncidentOverview pkg={pkg} reviewStatus={status} onInspectEvidence={inspect} onOpenFindings={() => openSection('findings')} onOpenTimeline={() => openSection('impact')} onOpenReview={() => openSection(pkg.remediation ? 'proposal' : 'findings')} onCompareRuns={canCompare ? () => openSection('compare') : undefined} />}
                      {section === 'findings' && <CausalChainView pkg={pkg} onInspectEvidence={inspect} />}
                      {section === 'proposal' && (
                        <div className="proposal-layout">
                          <RemediationView pkg={pkg} onInspectEvidence={inspect} />
                          {pkg.remediation && <ApprovalGatePanel key={pkg.run_id} pkg={pkg} busy={!!busy || loading} onDecide={decide} />}
                        </div>
                      )}
                      {section === 'impact' && <BlastRadiusGraph pkg={pkg} onInspectEvidence={inspect} />}
                      {section === 'compare' && <ReviewComparison key={pkg.run_id} pkg={pkg} trace={trace} onInspectEvidence={(item, runId) => setEvidence({ item, runId })} onOpenReview={() => openSection(pkg.remediation ? 'proposal' : 'findings')} />}
                      {section === 'activity' && <ReasoningTraceView pkg={pkg} trace={trace} onInspectEvidence={inspect} />}
                      {section === 'exports' && <UsageReproCard pkg={pkg} trace={trace} onInspectEvidence={inspect} />}
                      {section === 'findings' && !pkg.remediation && <ApprovalGatePanel key={pkg.run_id} pkg={pkg} busy={!!busy || loading} onDecide={decide} />}
                    </section>
                  </>
                )}
              </>
            )}
          </div>
        </main>
      </div>
      <EvidenceDrawer evidence={evidence?.item ?? null} runId={evidence?.runId} onClose={() => setEvidence(null)} />
    </div>
  );
}
