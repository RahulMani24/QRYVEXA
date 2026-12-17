import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Upload } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch } from '../lib/api.ts';

interface ProjectOverviewData {
  project: {
    id: string;
    name: string;
    description: string;
    ecosystem: string;
    is_sample_fixture: number;
    risk_score: number;
    risk_level: string;
    last_scan_id: string | null;
    created_at: string;
  };
  scans: Array<{
    id: string;
    source_label: string;
    osv_query_mode: string;
    total_components: number;
    vuln_count: number;
    secrets_count: number;
    integrity_violations: number;
    risk_score: number;
    risk_level: string;
    started_at: string;
  }>;
  riskAssessment: {
    summary: string;
    raw_finding_count: number;
    deduplicated_finding_count: number;
  } | null;
}

export function ProjectOverviewPage() {
  const { projectId } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const [data, setData] = useState<ProjectOverviewData | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!projectId) return;
    apiFetch<ProjectOverviewData>(`/api/projects/${projectId}`)
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load project.'));
  }, [projectId]);

  const handleRescanUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!projectId || !file) return;
    setUploading(true);
    setError('');
    try {
      const form = new FormData();
      form.append('archive', file);
      const res = await apiFetch<{ scan: { scanId: string } }>(
        `/api/projects/${projectId}/scan-upload`,
        { method: 'POST', body: form }
      );
      navigate(`/scans/${res.scan.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan upload failed.');
      setUploading(false);
    }
  };

  return (
    <ConsoleLayout
      title={data?.project.name || 'Project Overview'}
      breadcrumb="QRYVEXA / Projects / Overview"
      actions={
        <Link
          to="/projects"
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0D1524] border border-slate-700 rounded-lg hover:text-white"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>All Projects</span>
        </Link>
      }
    >
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      {data && (
        <div className="space-y-6">
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-xs text-slate-400">
                  {data.project.ecosystem} · {data.project.is_sample_fixture ? 'Sample Dataset Fixture' : 'Uploaded Project'}
                </div>
                <SeverityLabel severity={data.project.risk_level} />
              </div>
              <p className="text-sm text-slate-300">{data.project.description || 'No description provided.'}</p>
              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs">
                <span className="text-slate-400">Latest Risk Score</span>
                <span className="font-mono text-lg font-semibold text-white tabular-nums">
                  {data.project.risk_score}/100
                </span>
              </div>
              {data.riskAssessment && (
                <p className="text-xs text-slate-400 leading-relaxed">{data.riskAssessment.summary}</p>
              )}
            </div>

            <form
              onSubmit={handleRescanUpload}
              className="lg:col-span-5 rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-4"
            >
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Upload className="w-4 h-4 text-teal-400" aria-hidden="true" />
                <span>Upload Revision & Compare Integrity</span>
              </div>
              <input
                type="file"
                accept=".zip,.json,.txt,.toml,.mod,.xml,.yaml,.yml,.lock"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-medium file:bg-slate-800 file:text-slate-200"
              />
              <button
                type="submit"
                disabled={uploading || !file}
                className="w-full px-4 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 disabled:opacity-50"
              >
                {uploading ? 'Scanning Revision...' : 'Run DERIVERA Revision Scan'}
              </button>
            </form>
          </div>

          <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 text-sm font-semibold text-white">
              Scan History
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800/80">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Source Artifact</th>
                    <th className="py-2.5 px-4 font-medium text-right">Components</th>
                    <th className="py-2.5 px-4 font-medium text-right">Vulns</th>
                    <th className="py-2.5 px-4 font-medium text-right">Secrets</th>
                    <th className="py-2.5 px-4 font-medium text-right">Integrity Drift</th>
                    <th className="py-2.5 px-4 font-medium text-right">Score</th>
                    <th className="py-2.5 px-4 font-medium text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {data.scans.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-800/25">
                      <td className="py-3 px-4 text-slate-200">
                        {s.source_label}
                        <div className="text-[11px] text-slate-500">
                          {new Date(s.started_at).toLocaleString()} · OSV {s.osv_query_mode}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{s.total_components}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{s.vuln_count}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{s.secrets_count}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{s.integrity_violations}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-white">{s.risk_score}/100</td>
                      <td className="py-3 px-4 text-right">
                        <Link to={`/scans/${s.id}`} className="text-teal-400 hover:text-teal-300">
                          Open Scan
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </ConsoleLayout>
  );
}
