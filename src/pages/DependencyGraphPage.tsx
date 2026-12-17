import { useEffect, useMemo, useState } from 'react';
import { ZoomIn, ZoomOut } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch } from '../lib/api.ts';

interface GraphEdge {
  id: string;
  source_node: string;
  target_node: string;
  relationship: string;
  depth: number;
  is_vulnerable_path: number;
}

interface GraphFinding {
  package_name: string;
  package_version: string;
  ecosystem: string;
  severity: string;
  cve_id: string;
  osv_id: string;
}

export function DependencyGraphPage() {
  const [projects, setProjects] = useState<Array<{ id: string; name: string }>>([]);
  const [activeProjectId, setActiveProjectId] = useState('');
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [findings, setFindings] = useState<GraphFinding[]>([]);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);

  const loadGraph = async (projectId?: string) => {
    const q = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
    const res = await apiFetch<{
      projects: Array<{ id: string; name: string }>;
      activeProjectId?: string;
      edges: GraphEdge[];
      findings: GraphFinding[];
    }>(`/api/dependency-graph${q}`);
    setProjects(res.projects);
    if (res.activeProjectId) setActiveProjectId(res.activeProjectId);
    setEdges(res.edges);
    setFindings(res.findings);
  };

  useEffect(() => {
    void loadGraph();
  }, []);

  const layout = useMemo(() => {
    const nodeLevels = new Map<string, number>();
    for (const e of edges) {
      if (!nodeLevels.has(e.source_node)) {
        nodeLevels.set(e.source_node, Math.max(0, e.depth - 1));
      }
      const prevTarget = nodeLevels.get(e.target_node) ?? e.depth;
      nodeLevels.set(e.target_node, Math.max(prevTarget, e.depth));
    }

    const byDepth = new Map<number, string[]>();
    for (const [node, d] of nodeLevels.entries()) {
      const list = byDepth.get(d) || [];
      list.push(node);
      byDepth.set(d, list);
    }

    const positions = new Map<string, { x: number; y: number; depth: number }>();
    const maxDepth = Math.max(0, ...Array.from(byDepth.keys()));
    const width = Math.max(760, (maxDepth + 1) * 260);
    let maxRows = 1;

    for (const [depth, list] of byDepth.entries()) {
      maxRows = Math.max(maxRows, list.length);
      list.forEach((node, idx) => {
        positions.set(node, {
          x: 110 + depth * 250,
          y: 70 + idx * 72,
          depth,
        });
      });
    }

    const height = Math.max(420, maxRows * 76 + 80);
    const vulnSet = new Set(findings.map((f) => `${f.ecosystem}:${f.package_name}@${f.package_version}`));

    return { positions, width, height, vulnSet };
  }, [edges, findings]);

  const selectedVulns = useMemo(() => {
    if (!selectedNode) return [];
    return findings.filter((f) => `${f.ecosystem}:${f.package_name}@${f.package_version}` === selectedNode);
  }, [selectedNode, findings]);

  return (
    <ConsoleLayout
      title="Dependency Graph"
      breadcrumb="QRYVEXA / DERIVERA D5 · Transitive Chains"
      actions={
        <div className="flex items-center gap-2">
          <select
            aria-label="Select project graph"
            value={activeProjectId}
            onChange={(e) => void loadGraph(e.target.value)}
            className="px-3 py-1.5 text-xs bg-[#0D1524] border border-slate-700 rounded-lg text-white"
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.6, z - 0.15))}
            className="p-2 bg-[#0D1524] border border-slate-700 rounded-lg text-slate-300 hover:text-white"
            aria-label="Zoom out graph"
          >
            <ZoomOut className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(1.6, z + 0.15))}
            className="p-2 bg-[#0D1524] border border-slate-700 rounded-lg text-slate-300 hover:text-white"
            aria-label="Zoom in graph"
          >
            <ZoomIn className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      }
    >
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-9 rounded-xl bg-[#0D1524] border border-slate-800 overflow-auto max-h-[620px] p-4">
          {edges.length === 0 ? (
            <div className="py-20 text-center text-xs text-slate-400">
              No dependency edges recorded yet. Run a scan on a project with package manifests.
            </div>
          ) : (
            <svg
              width={layout.width * zoom}
              height={layout.height * zoom}
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              className="block"
            >
              {edges.map((e) => {
                const src = layout.positions.get(e.source_node);
                const dst = layout.positions.get(e.target_node);
                if (!src || !dst) return null;
                const isVuln = e.is_vulnerable_path === 1 || layout.vulnSet.has(e.target_node);
                return (
                  <line
                    key={e.id}
                    x1={src.x + 85}
                    y1={src.y}
                    x2={dst.x - 85}
                    y2={dst.y}
                    stroke={isVuln ? '#EF4444' : '#334155'}
                    strokeWidth={isVuln ? 2 : 1.25}
                    strokeDasharray={e.relationship === 'transitive' ? '4 3' : undefined}
                  />
                );
              })}

              {Array.from(layout.positions.entries()).map(([node, pos]) => {
                const isVuln = layout.vulnSet.has(node);
                const isSelected = selectedNode === node;
                const label = node.replace(/^(npm|PyPI|Go|crates\.io|Maven):/, '');
                return (
                  <g
                    key={node}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => setSelectedNode(node)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={-88}
                      y={-20}
                      width={176}
                      height={40}
                      rx={8}
                      fill={isSelected ? '#134E4A' : '#090F1C'}
                      stroke={isVuln ? '#EF4444' : isSelected ? '#14B8A6' : pos.depth === 0 ? '#06B6D4' : '#1E293B'}
                      strokeWidth={isSelected || isVuln ? 1.75 : 1}
                    />
                    <text
                      x={0}
                      y={4}
                      textAnchor="middle"
                      fill={isVuln ? '#FCA5A5' : '#E2E8F0'}
                      fontSize={11}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {label.length > 22 ? `${label.slice(0, 20)}..` : label}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        <div className="lg:col-span-3 rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-4">
          <h2 className="font-display text-sm font-semibold text-white">Node Inspector</h2>
          <div className="text-xs text-slate-400 space-y-1.5">
            <div>Solid line: direct dependency</div>
            <div>Dashed line: transitive dependency</div>
            <div className="text-red-400">Red highlight: vulnerable node/path</div>
          </div>

          {selectedNode ? (
            <div className="pt-3 border-t border-slate-800 space-y-3">
              <div className="font-mono text-xs text-teal-400 break-all">{selectedNode}</div>
              <div className="text-xs text-slate-400">
                Outgoing edges: {edges.filter((e) => e.source_node === selectedNode).length} · Incoming:{' '}
                {edges.filter((e) => e.target_node === selectedNode).length}
              </div>
              {selectedVulns.length > 0 ? (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-red-400">Linked Advisories</div>
                  {selectedVulns.map((v, i) => (
                    <div key={i} className="p-2.5 rounded-lg bg-[#060B14] border border-red-900/50 text-xs">
                      <div className="font-mono text-white">{v.cve_id || v.osv_id}</div>
                      <div className="text-[11px] text-slate-400">{v.severity}</div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-400">No known CVEs matched directly on this node.</div>
              )}
            </div>
          ) : (
            <div className="pt-3 border-t border-slate-800 text-xs text-slate-500">
              Click any package node in the graph to inspect edges and linked CVEs.
            </div>
          )}
        </div>
      </div>
    </ConsoleLayout>
  );
}
