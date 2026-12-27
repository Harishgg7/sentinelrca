import type {
  ApprovalPackage,
  BundleListItem,
  HealthInfo,
  HumanAction,
  HumanDecision,
  ReasoningTrace,
  TraceEvent,
} from '../types/package';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const payload = await res.json().catch(() => null);
    throw new Error(typeof payload?.detail === "string" ? payload.detail : `Request failed (HTTP ${res.status})`);
  }
  if (!res.headers.get("content-type")?.includes("application/json")) {
    throw new Error("The API returned an unexpected response. Restart the local server after updating.");
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => fetchJson<HealthInfo>('/api/health'),
  listBundles: () => fetchJson<BundleListItem[]>('/api/bundles'),
  getSnapshot: (id: string) => fetchJson<{ package: ApprovalPackage; trace: ReasoningTrace | null }>(
    `/api/incidents/${encodeURIComponent(id)}/snapshot`,
  ),
  getPackage: (id: string, runId?: string, signal?: AbortSignal) => fetchJson<ApprovalPackage>(
    `/api/incidents/${encodeURIComponent(id)}/package${runId ? `?run_id=${encodeURIComponent(runId)}` : ''}`, { signal },
  ),
  getDiagnosis: (id: string, runId?: string) => fetchJson<Record<string, unknown>>(
    `/api/incidents/${encodeURIComponent(id)}/diagnosis.json${runId ? `?run_id=${encodeURIComponent(runId)}` : ''}`,
  ),
  getTrace: (id: string) => fetchJson<ReasoningTrace>(`/api/incidents/${encodeURIComponent(id)}/trace`),
  runIncident: (
    id: string,
    outcome_target: 'outcome_01' | 'outcome_02' = 'outcome_02',
    simulate_write_trap = false,
  ) =>
    fetchJson<{ package: ApprovalPackage; trace: ReasoningTrace }>(
      `/api/incidents/${encodeURIComponent(id)}/run`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ outcome_target, simulate_write_trap }),
      },
    ),
  streamIncident: (
    id: string,
    outcome_target: 'outcome_01' | 'outcome_02' = 'outcome_02',
    simulate_write_trap = false,
    onEvent?: (ev: TraceEvent) => void,
  ) =>
    new Promise<{ package: ApprovalPackage; trace: ReasoningTrace }>((resolve, reject) => {
      const params = new URLSearchParams({
        outcome_target,
        simulate_write_trap: String(simulate_write_trap),
      });
      const source = new EventSource(`/api/incidents/${encodeURIComponent(id)}/run/stream?${params.toString()}`);
      let settled = false;
      source.onmessage = (msg) => {
        try {
          const payload = JSON.parse(msg.data) as
            | { type: 'trace_event'; event: TraceEvent }
            | { type: 'complete'; package: ApprovalPackage; trace: ReasoningTrace }
            | { type: 'error'; message: string };
          if (payload.type === 'trace_event') {
            onEvent?.(payload.event);
          } else if (payload.type === 'complete') {
            settled = true;
            source.close();
            resolve({ package: payload.package, trace: payload.trace });
          } else if (payload.type === 'error') {
            settled = true;
            source.close();
            reject(new Error(payload.message || 'Streaming investigation failed'));
          }
        } catch (err) {
          settled = true;
          source.close();
          reject(err instanceof Error ? err : new Error('Invalid stream payload'));
        }
      };
      source.onerror = () => {
        if (!settled) {
          settled = true;
          source.close();
          reject(new Error('Live investigation stream disconnected.'));
        }
      };
    }),
  runAll: (outcome_target: 'outcome_01' | 'outcome_02' = 'outcome_02', confirm_hosted = false) =>
    fetchJson<{ count: number }>(
      `/api/run-all?outcome_target=${encodeURIComponent(outcome_target)}&confirm_hosted=${confirm_hosted}`,
      { method: 'POST' },
    ),
  uploadBundle: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return fetchJson<{ bundle_id: string; package: ApprovalPackage; trace: ReasoningTrace }>(
      '/api/bundles/upload',
      { method: 'POST', body: fd },
    );
  },
  submitDecision: (
    id: string,
    run_id: string,
    action: HumanAction,
    reviewer: string,
    notes: string,
    package_id?: string | null,
    remediation_digest?: string | null,
    evidence_ids?: string[],
    evidence_digest?: string | null,
  ) =>
    fetchJson<{
      decision: HumanDecision;
      applied: false;
      reinvestigated: boolean;
      package: ApprovalPackage;
      trace: ReasoningTrace | null;
    }>(`/api/incidents/${encodeURIComponent(id)}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        incident_id: id,
        run_id,
        action,
        reviewer,
        notes,
        reinvestigate_on_request: true,
        ...(package_id ? { package_id } : {}),
        ...(remediation_digest ? { remediation_digest } : {}),
        ...(evidence_ids ? { evidence_ids } : {}),
        ...(evidence_digest ? { evidence_digest } : {}),
      }),
    }),
};
