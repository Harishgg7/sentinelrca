import React from 'react';
import type { ApprovalPackage } from '../types/package';
import { FullEvidenceTimeline } from './IncidentTimeline';

interface Props {
  pkg: ApprovalPackage;
  onInspectEvidence: (evId: string) => void;
}

const roleStyles: Record<string, { stroke: string; label: string }> = {
  first_affected: { stroke: 'var(--sev-crit)', label: 'ORIGIN' },
  alerted_symptom: { stroke: 'var(--sev-med)', label: 'ALERTED' },
  downstream: { stroke: 'var(--sev-high)', label: 'DOWNSTREAM' },
  upstream: { stroke: 'var(--text-muted)', label: 'UPSTREAM' },
  neighbor: { stroke: 'var(--text-muted)', label: 'NODE' },
};

export const BlastRadiusGraph: React.FC<Props> = ({ pkg, onInspectEvidence }) => {
  const { lineage_subgraph: graph } = pkg.investigation;
  const nodeW = 178;
  const nodeH = 56;
  const gap = 44;
  const padX = 20;

  const indeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  graph.nodes.forEach((n) => {
    indeg.set(n.id, 0);
    adj.set(n.id, []);
  });
  graph.edges.forEach((e) => {
    if (adj.has(e.source) && indeg.has(e.target)) {
      adj.get(e.source)!.push(e.target);
      indeg.set(e.target, (indeg.get(e.target) || 0) + 1);
    }
  });
  const ordered: typeof graph.nodes = [];
  const queue = graph.nodes.filter((n) => (indeg.get(n.id) || 0) === 0);
  const seen = new Set<string>();
  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (seen.has(cur.id)) continue;
    seen.add(cur.id);
    ordered.push(cur);
    for (const nxt of adj.get(cur.id) || []) {
      indeg.set(nxt, (indeg.get(nxt) || 1) - 1);
      if (indeg.get(nxt) === 0) {
        const nodeObj = graph.nodes.find((n) => n.id === nxt);
        if (nodeObj) queue.push(nodeObj);
      }
    }
  }
  graph.nodes.forEach((n) => {
    if (!seen.has(n.id)) ordered.push(n);
  });

  const pos = new Map<string, { x: number; y: number }>();
  const depth = new Map<string, number>();
  const columns = new Map<number, number>();
  for (const node of ordered) {
    const column = depth.get(node.id) ?? 0;
    const row = columns.get(column) ?? 0;
    columns.set(column, row + 1);
    pos.set(node.id, { x: padX + column * (nodeW + gap), y: 20 + row * (nodeH + 18) });
    for (const next of adj.get(node.id) ?? []) {
      if (!pos.has(next)) depth.set(next, Math.max(depth.get(next) ?? 0, column + 1));
    }
  }
  const svgW = Math.max(300, (Math.max(0, ...columns.keys()) + 1) * (nodeW + gap) - gap + padX * 2);
  const svgH = 22 + Math.max(1, ...columns.values()) * (nodeH + 18);

  return (
    <div className="space-y-6">
      <FullEvidenceTimeline key={pkg.run_id} pkg={pkg} onInspectEvidence={onInspectEvidence} />
      <div>
        <div className="mb-2 flex items-center justify-between font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
          <span>Dependency Lineage DAG</span>
          <span>blast radius: {Math.round(graph.blast_radius_score * 100)}% ({graph.downstream_nodes.length} downstream)</span>
        </div>

        <div className="overflow-x-auto border border-[var(--border)] bg-[var(--code-bg)] p-4">
          <svg
            width={svgW}
            height={svgH}
            viewBox={`0 0 ${svgW} ${svgH}`}
            className="block h-auto max-w-none"
            role="img"
            aria-label="Dependency lineage graph"
          >
            <defs>
              <marker id="arrow-mono" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                <path d="M0,0 L0,6 L7,3 z" fill="var(--text-muted)" />
              </marker>
            </defs>
            {graph.edges.map((e, i) => {
              const s = pos.get(e.source);
              const t = pos.get(e.target);
              if (!s || !t) return null;
              return (
                <path
                  key={i}
                  d={`M${s.x + nodeW},${s.y + nodeH / 2} C${s.x + nodeW + 16},${s.y + nodeH / 2} ${t.x - 20},${t.y + nodeH / 2} ${t.x - 4},${t.y + nodeH / 2}`}
                  fill="none"
                  stroke="var(--text-muted)"
                  strokeWidth="1.25"
                  markerEnd="url(#arrow-mono)"
                />
              );
            })}
            {ordered.map((node) => {
              const p = pos.get(node.id)!;
              const style = roleStyles[node.role] || roleStyles.neighbor;
              return (
                <g key={node.id} transform={`translate(${p.x}, ${p.y})`}>
                  <rect
                    width={nodeW}
                    height={nodeH}
                    rx="2"
                    fill="var(--surface)"
                    stroke={node.role === 'first_affected' ? style.stroke : 'var(--border-strong)'}
                    strokeWidth={node.role === 'first_affected' ? 1.75 : 1}
                  />
                  <rect x="0" y="0" width="3" height={nodeH} fill={style.stroke} />
                  <title>{node.label} ({style.label})</title>
                  <text x="12" y="20" fill={style.stroke} fontSize="9" fontWeight="600" fontFamily="var(--font-mono)" letterSpacing="0.08em">
                    {style.label}
                  </text>
                  <text x="12" y="39" fill="var(--text)" fontSize="10.5" fontWeight="500" fontFamily="var(--font-mono)">
                    {node.label.length > 22 ? node.label.slice(0, 21) + '…' : node.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
        <details className="mt-3 text-sm">
          <summary>Dependency list</summary>
          <ul>{graph.edges.map((edge, index) => <li key={index}><code>{edge.source} → {edge.target}</code></li>)}</ul>
        </details>
      </div>

    </div>
  );
};
