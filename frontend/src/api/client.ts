import type {
  ApprovalPackage,
  BundleListItem,
  HealthInfo,
  HumanAction,
  HumanDecision,
  ReasoningTrace,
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
  runAll: (outcome_target: 'outcome_01' | 'outcome_02' = 'outcome_02') =>
    fetchJson<{ count: number }>(`/api/run-all?outcome_target=${outcome_target}`, { method: 'POST' }),
  uploadBundle: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return fetchJson<{ bundle_id: string; package: ApprovalPackage; trace: ReasoningTrace }>(
      '/api/bundles/upload',
      { method: 'POST', body: fd },
    );
  },
  submitDecision: (id: string, run_id: string, action: HumanAction, reviewer: string, notes: string) =>
    fetchJson<{
      decision: HumanDecision;
      applied: false;
      reinvestigated: boolean;
      package: ApprovalPackage;
      trace: ReasoningTrace | null;
    }>(`/api/incidents/${encodeURIComponent(id)}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ run_id, action, reviewer, notes, reinvestigate_on_request: true }),
    }),
};
