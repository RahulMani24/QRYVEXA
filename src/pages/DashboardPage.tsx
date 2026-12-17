import { useEffect, useMemo, useState, type DragEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ArrowRight,
  ArrowUpRight,
  FileDown,
  FlaskConical,
  Plus,
  Search,
  Upload,
} from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch, downloadProtectedFile } from '../lib/api.ts';

interface DashboardData {
  summary: {
    totalProjects: number;
    totalScans: number;
    totalComponents: number;
    openIncidentsCount: number;
    severityCounts: Record<string, number>;
    engineCounts: Record<string, number>;
  };
  projects: Array<{
    id: string;
    name: string;
    ecosystem: string;
    risk_score: number;
    risk_level: string;
    is_sample_fixture: number;
    last_scan_id: string | null;
    updated_at: string;
  }>;
  recentScans: Array<{
    id: string;
    project_id: string;
    project_name: string;
    source_label: string;
    osv_query_mode: string;
    total_components: number;
    vuln_count: number;
    secrets_count: number;
    integrity_violations: number;
    risk_score: number;
    risk_level: string;
    is_sample_fixture: number;
    started_at: string;
  }>;
  openIncidents: Array<{
    id: string;
    project_name: string;
    title: string;
    severity: string;
    status: string;
    recommended_action: string;
    created_at: string;
  }>;
}

const DERIVERA_ROUTES = [
  { code: 'D1', name: 'Components', route: '/sbom', desc: 'Manifest & lockfile discovery' },
  { code: 'D2', name: 'CycloneDX SBOM', route: '/sbom', desc: 'PURLs & software inventory' },
  { code: 'D3', name: 'OSV Advisories', route: '/vulnerabilities', desc: 'CVE & fixed-version matching' },
  { code: 'D4', name: 'Integrity Guard', route: '/integrity', desc: 'SHA-256 & Cosign verification' },
  { code: 'D5', name: 'Graph Chains', route: '/dependency-graph', desc: 'Transitive exposure mapping' },
  { code: 'D6', name: 'Threat Intel', route: '/threats', desc: 'Secrets, hooks & typosquats' },
  { code: 'D7', name: 'Risk Engine', route: '/derivera', desc: 'Deduplicated scoring model' },
  { code: 'D8', name: 'Response', route: '/incidents', desc: 'Approval-gated triage' },
];

export function DashboardPage() {
  const navigate = useNavigate();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [runningSample, setRunningSample] = useState(false);

  const [scanFilter, setScanFilter] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [quickUploading, setQuickUploading] = useState(false);

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiFetch<DashboardData>('/api/dashboard');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load security overview.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleRunSampleFixture = async () => {
    setRunningSample(true);
    setError('');
    try {
      const res = await apiFetch<{ scan: { scanId: string } }>('/api/projects/sample-fixture/scan', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      navigate(`/scans/${res.scan.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sample fixture scan failed.');
      setRunningSample(false);
    }
  };

  const handleQuickFileDrop = async (file: File) => {
    setError('');
    setQuickUploading(true);
    try {
      const baseName = file.name.replace(/\.(zip|json|txt|toml|mod|xml)$/i, '') || 'Uploaded Project';
      const created = await apiFetch<{ project: { id: string } }>('/api/projects', {
        method: 'POST',
        body: JSON.stringify({
          name: baseName,
          description: `Quick scan initiated from ${file.name}`,
          ecosystem: 'mixed',
        }),
      });
      const form = new FormData();
      form.append('archive', file);
      const scanned = await apiFetch<{ scan: { scanId: string } }>(
        `/api/projects/${created.project.id}/scan-upload`,
        { method: 'POST', body: form }
      );
      navigate(`/scans/${scanned.scan.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Quick upload scan failed.');
      setQuickUploading(false);
    }
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleQuickFileDrop(file);
  };

  const portfolioStats = useMemo(() => {
    if (!data || data.projects.length === 0) {
      return { avgScore: 0, posture: 'NONE', critHigh: 0 };
    }
    const scanned = data.projects.filter((p) => p.last_scan_id);
    const avgScore =
      scanned.length > 0
        ? Math.round((scanned.reduce((acc, p) => acc + p.risk_score, 0) / scanned.length) * 10) / 10
        : 0;
    const posture =
      avgScore >= 75
        ? 'CRITICAL'
        : avgScore >= 50
          ? 'HIGH'
          : avgScore >= 25
            ? 'MEDIUM'
            : avgScore > 0
              ? 'LOW'
              : 'NONE';
    const critHigh = (data.summary.severityCounts.CRITICAL || 0) + (data.summary.severityCounts.HIGH || 0);
    return { avgScore, posture, critHigh };
  }, [data]);

  const scanTrendData = useMemo(() => {
    if (!data) return [];
    return data.recentScans
      .slice(0, 8)
      .reverse()
      .map((s, idx) => ({
        label: s.project_name.length > 14 ? `${s.project_name.slice(0, 12)}..` : s.project_name,
        order: `#${idx + 1}`,
        riskScore: s.risk_score,
        vulns: s.vuln_count,
      }));
  }, [data]);

  const engineChartData = useMemo(() => {
    if (!data) return [];
    return [
      { name: 'D3 Advisories', count: data.summary.engineCounts.D3 || 0, color: '#14B8A6' },
      { name: 'D4 Integrity', count: data.summary.engineCounts.D4 || 0, color: '#06B6D4' },
      { name: 'D5 Graph Risk', count: data.summary.engineCounts.D5 || 0, color: '#8B5CF6' },
      { name: 'D6 Threats', count: data.summary.engineCounts.D6 || 0, color: '#F97316' },
    ];
  }, [data]);

  const filteredScans = useMemo(() => {
    if (!data) return [];
    const q = scanFilter.trim().toLowerCase();
    if (!q) return data.recentScans.slice(0, 8);
    return data.recentScans.filter(
      (s) =>
        s.project_name.toLowerCase().includes(q) ||
        s.source_label.toLowerCase().includes(q) ||
        s.risk_level.toLowerCase().includes(q)
    );
  }, [data, scanFilter]);

  const ringRadius = 42;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset = ringCircumference - (portfolioStats.avgScore / 100) * ringCircumference;
  const ringColor =
    portfolioStats.avgScore >= 75
      ? '#EF4444'
      : portfolioStats.avgScore >= 50
        ? '#F97316'
        : portfolioStats.avgScore >= 25
          ? '#F59E0B'
          : '#14B8A6';

  return (
    <ConsoleLayout
      title="Security Overview"
      breadcrumb="QRYVEXA / Command Center"
      actions={
        <>
          <button
            type="button"
            onClick={handleRunSampleFixture}
            disabled={runningSample}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1524] border border-slate-700 rounded-lg hover:border-teal-500/60 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <FlaskConical className="w-3.5 h-3.5 text-teal-400" aria-hidden="true" />
            <span>{runningSample ? 'Scanning Fixture...' : 'Scan Sample Fixture'}</span>
          </button>
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>New Project</span>
          </Link>
        </>
      }
    >
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="space-y-6">
          <div className="h-44 rounded-xl bg-[#0D1524] border border-slate-800 animate-pulse" />
          <div className="grid lg:grid-cols-2 gap-6">
            <div className="h-64 rounded-xl bg-[#0D1524] border border-slate-800 animate-pulse" />
            <div className="h-64 rounded-xl bg-[#0D1524] border border-slate-800 animate-pulse" />
          </div>
        </div>
      ) : data ? (
        <div className="space-y-6">
          {/* Executive Posture + Quick Dropzone */}
          <div className="grid lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-8 rounded-xl bg-[#0D1524] border border-slate-800 p-6 flex flex-col justify-between">
              <div className="flex flex-col sm:flex-row sm:items-center gap-6">
                {/* Custom Precision Radial Gauge */}
                <div className="flex items-center gap-5 shrink-0">
                  <div className="relative w-28 h-28 flex items-center justify-center">
                    <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
                      <circle
                        cx="50"
                        cy="50"
                        r={ringRadius}
                        fill="none"
                        stroke="#1E293B"
                        strokeWidth="8"
                      />
                      <circle
                        cx="50"
                        cy="50"
                        r={ringRadius}
                        fill="none"
                        stroke={ringColor}
                        strokeWidth="8"
                        strokeLinecap="round"
                        strokeDasharray={ringCircumference}
                        strokeDashoffset={ringOffset}
                      />
                    </svg>
                    <div className="absolute inset-0 flex flex-col items-center justify-center">
                      <span className="font-mono text-2xl font-bold text-white tabular-nums">
                        {portfolioStats.avgScore}
                      </span>
                      <span className="text-[10px] text-slate-500">Avg Risk</span>
                    </div>
                  </div>

                  <div>
                    <div className="text-xs text-slate-400">Portfolio Exposure Posture</div>
                    <div className="mt-1">
                      <SeverityLabel severity={portfolioStats.posture} />
                    </div>
                    <p className="mt-2 text-xs text-slate-400 max-w-xs leading-relaxed">
                      {data.projects.length === 0
                        ? 'Upload a repository archive or run the Sample Dataset Fixture to populate live DERIVERA telemetry.'
                        : `Computed across ${data.summary.totalProjects} monitored projects and ${data.summary.totalComponents} inventoried components without double-counting.`}
                    </p>
                  </div>
                </div>

                {/* Clean Vertical Divider Metrics */}
                <div className="flex-1 grid grid-cols-2 sm:grid-cols-2 gap-4 sm:border-l sm:border-slate-800 sm:pl-6">
                  <Link to="/projects" className="group">
                    <div className="text-xs text-slate-400 group-hover:text-slate-300">Projects</div>
                    <div className="mt-0.5 font-mono text-xl font-semibold text-white tabular-nums">
                      {data.summary.totalProjects}
                    </div>
                  </Link>
                  <Link to="/sbom" className="group">
                    <div className="text-xs text-slate-400 group-hover:text-slate-300">SBOM Components</div>
                    <div className="mt-0.5 font-mono text-xl font-semibold text-white tabular-nums">
                      {data.summary.totalComponents}
                    </div>
                  </Link>
                  <Link to="/vulnerabilities" className="group">
                    <div className="text-xs text-slate-400 group-hover:text-slate-300">Critical & High</div>
                    <div className="mt-0.5 font-mono text-xl font-semibold text-orange-400 tabular-nums">
                      {portfolioStats.critHigh}
                    </div>
                  </Link>
                  <Link to="/incidents" className="group">
                    <div className="text-xs text-slate-400 group-hover:text-slate-300">Open Incidents</div>
                    <div className="mt-0.5 font-mono text-xl font-semibold text-teal-400 tabular-nums">
                      {data.summary.openIncidentsCount}
                    </div>
                  </Link>
                </div>
              </div>

              {/* Interactive DERIVERA Engine Strip */}
              <div className="mt-6 pt-5 border-t border-slate-800/80 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
                {DERIVERA_ROUTES.map((eng) => (
                  <Link
                    key={eng.code}
                    to={eng.route}
                    title={eng.desc}
                    className="p-2.5 rounded-lg bg-[#080D18] border border-slate-800/90 hover:border-teal-500/50 transition-colors"
                  >
                    <div className="font-mono text-[11px] font-semibold text-teal-400">{eng.code}</div>
                    <div className="mt-0.5 text-[11px] font-medium text-slate-200 truncate">{eng.name}</div>
                  </Link>
                ))}
              </div>
            </div>

            {/* Drag-and-Drop Instant Scan Card */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={onDrop}
              className={`lg:col-span-4 rounded-xl border p-6 flex flex-col justify-between transition-colors ${
                dragActive
                  ? 'bg-teal-500/10 border-teal-400'
                  : 'bg-[#0D1524] border-slate-800'
              }`}
            >
              <div>
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Upload className="w-4 h-4 text-teal-400" aria-hidden="true" />
                  <span>Quick Static Ingestion</span>
                </div>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  Drop a <span className="font-mono text-slate-300">.zip</span> project archive or manifest
                  (<span className="font-mono text-slate-300">package.json</span>,{' '}
                  <span className="font-mono text-slate-300">requirements.txt</span>,{' '}
                  <span className="font-mono text-slate-300">go.mod</span>) to automatically register and scan it.
                </p>
              </div>

              <div className="mt-5 space-y-2.5">
                <label className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 cursor-pointer transition-colors">
                  <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{quickUploading ? 'Running DERIVERA Scan...' : 'Choose File to Scan'}</span>
                  <input
                    type="file"
                    accept=".zip,.json,.txt,.toml,.mod,.xml,.yaml,.yml,.lock"
                    disabled={quickUploading}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) void handleQuickFileDrop(f);
                    }}
                    className="sr-only"
                  />
                </label>

                <button
                  type="button"
                  onClick={handleRunSampleFixture}
                  disabled={runningSample}
                  className="w-full flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#080D18] border border-slate-700 rounded-lg hover:border-slate-600 transition-colors"
                >
                  <FlaskConical className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
                  <span>{runningSample ? 'Running Sample...' : 'Evaluate Sample Fixture'}</span>
                </button>
              </div>
            </div>
          </div>

          {/* Analytics Row */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-xl bg-[#0D1524] border border-slate-800 p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-sm font-semibold text-white">Scan Risk Trajectory</h2>
                  <p className="text-[11px] text-slate-500">Composite DERIVERA D7 scores across recent scans</p>
                </div>
                <Link to="/derivera" className="text-xs text-teal-400 hover:text-teal-300">
                  Risk breakdown
                </Link>
              </div>
              {scanTrendData.length === 0 ? (
                <div className="h-56 flex items-center justify-center text-xs text-slate-500">
                  Run your first scan to plot risk trajectories.
                </div>
              ) : (
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={scanTrendData}>
                      <defs>
                        <linearGradient id="riskAreaGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#14B8A6" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                      <XAxis dataKey="label" stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                      <YAxis domain={[0, 100]} stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#090F1C',
                          borderColor: '#1E293B',
                          borderRadius: 8,
                          fontSize: 12,
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="riskScore"
                        name="Risk Score"
                        stroke="#14B8A6"
                        strokeWidth={2}
                        fill="url(#riskAreaGrad)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="lg:col-span-5 rounded-xl bg-[#0D1524] border border-slate-800 p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-sm font-semibold text-white">Engine Signal Distribution</h2>
                  <p className="text-[11px] text-slate-500">Verified findings grouped by engine</p>
                </div>
                <Link to="/threats" className="text-xs text-teal-400 hover:text-teal-300">
                  Threat feed
                </Link>
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={engineChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                    <XAxis dataKey="name" stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#090F1C',
                        borderColor: '#1E293B',
                        borderRadius: 8,
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]}>
                      {engineChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Operational Tables Row */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-display text-sm font-semibold text-white">Recent Scan Activity</h2>
                <div className="relative w-56">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
                  <input
                    type="text"
                    value={scanFilter}
                    onChange={(e) => setScanFilter(e.target.value)}
                    placeholder="Filter scans..."
                    aria-label="Filter recent scans"
                    className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#060B14] border border-slate-800 rounded-md text-slate-200 focus:outline-none focus:border-teal-500/60"
                  />
                </div>
              </div>

              {filteredScans.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No scans recorded yet. Drop a manifest file or run the Sample Dataset Fixture above.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="text-slate-400 border-b border-slate-800/80">
                      <tr>
                        <th className="py-2.5 px-4 font-medium">Project</th>
                        <th className="py-2.5 px-4 font-medium text-right">Packages</th>
                        <th className="py-2.5 px-4 font-medium text-right">Vulns</th>
                        <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                        <th className="py-2.5 px-4 font-medium">Posture</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredScans.map((s) => (
                        <tr key={s.id} className="hover:bg-slate-800/25">
                          <td className="py-3 px-4">
                            <div className="font-medium text-slate-200">{s.project_name}</div>
                            <div className="text-[11px] text-slate-500">
                              {s.source_label} · OSV {s.osv_query_mode}
                            </div>
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                            {s.total_components}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                            {s.vuln_count}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-white">
                            {s.risk_score}/100
                          </td>
                          <td className="py-3 px-4">
                            <SeverityLabel severity={s.risk_level} />
                          </td>
                          <td className="py-3 px-4 text-right">
                            <div className="inline-flex items-center gap-3">
                              <button
                                type="button"
                                onClick={() =>
                                  downloadProtectedFile(`/api/sboms/${s.id}/export`, `sbom-${s.id.slice(0, 8)}.json`)
                                }
                                className="text-slate-400 hover:text-teal-400"
                                title="Export CycloneDX SBOM"
                                aria-label={`Export SBOM for ${s.project_name}`}
                              >
                                <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
                              </button>
                              <Link
                                to={`/scans/${s.id}`}
                                className="inline-flex items-center gap-1 text-teal-400 hover:text-teal-300"
                              >
                                <span>Inspect</span>
                                <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                              </Link>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="lg:col-span-4 rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden flex flex-col">
              <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                <h2 className="font-display text-sm font-semibold text-white">Defense Triage Queue</h2>
                <Link to="/incidents" className="text-xs text-teal-400 hover:text-teal-300 inline-flex items-center gap-1">
                  <span>All</span>
                  <ArrowRight className="w-3 h-3" aria-hidden="true" />
                </Link>
              </div>
              {data.openIncidents.length === 0 ? (
                <div className="p-6 text-xs text-slate-400 flex-1 flex items-center justify-center text-center">
                  No open Critical or High incidents awaiting analyst approval.
                </div>
              ) : (
                <div className="divide-y divide-slate-800/60 flex-1">
                  {data.openIncidents.slice(0, 5).map((inc) => (
                    <Link
                      key={inc.id}
                      to="/incidents"
                      className="block p-4 hover:bg-slate-800/25 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <SeverityLabel severity={inc.severity} />
                        <span className="font-mono text-[11px] text-slate-500">{inc.status}</span>
                      </div>
                      <div className="mt-1.5 text-xs font-medium text-slate-200 line-clamp-1">{inc.title}</div>
                      <div className="mt-1 text-[11px] text-slate-500 truncate">{inc.project_name}</div>
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </ConsoleLayout>
  );
}
