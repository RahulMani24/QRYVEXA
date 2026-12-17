import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, FileDown } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch, downloadProtectedFile } from '../lib/api.ts';

interface ScanRecord {
  id: string;
  project_id: string;
  project_name: string;
  source_label: string;
  is_sample_fixture: number;
  osv_query_mode: string;
  total_files: number;
  total_components: number;
  vuln_count: number;
  secrets_count: number;
  integrity_violations: number;
  malicious_indicators: number;
  risk_score: number;
  risk_level: string;
  engine_timings_json: string;
  started_at: string;
}

interface FindingRecord {
  id: string;
  engine: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  package_name: string;
  package_version: string;
  cve_id: string;
  osv_id: string;
  file_path: string;
  remediation: string;
}

export function ScanResultsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [detail, setDetail] = useState<{
    scan: ScanRecord;
    findings: FindingRecord[];
    riskAssessment: { summary: string; raw_finding_count: number; deduplicated_finding_count: number } | null;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    setError('');
    if (scanId) {
      apiFetch<{ scan: ScanRecord; findings: FindingRecord[]; riskAssessment: any }>(`/api/scans/${scanId}`)
        .then((res) => setDetail(res))
        .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load scan details.'))
        .finally(() => setLoading(false));
    } else {
      apiFetch<{ scans: ScanRecord[] }>('/api/scans')
        .then((res) => setScans(res.scans))
        .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load scans.'))
        .finally(() => setLoading(false));
    }
  }, [scanId]);

  if (scanId && detail) {
    const timings = (() => {
      try {
        return JSON.parse(detail.scan.engine_timings_json || '{}') as Record<string, number>;
      } catch {
        return {};
      }
    })();

    return (
      <ConsoleLayout
        title={`Scan Results · ${detail.scan.project_name}`}
        breadcrumb="QRYVEXA / Scans / Detail"
        actions={
          <button
            type="button"
            onClick={() => downloadProtectedFile(`/api/sboms/${detail.scan.id}/export`, `sbom-${detail.scan.id}.json`)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1524] border border-slate-700 rounded-lg hover:border-teal-500/60"
          >
            <FileDown className="w-3.5 h-3.5 text-teal-400" aria-hidden="true" />
            <span>Export CycloneDX SBOM</span>
          </button>
        }
      >
        <div className="space-y-6">
          {detail.scan.is_sample_fixture === 1 && (
            <div className="p-3.5 rounded-lg bg-slate-900 border border-teal-500/30 text-xs text-slate-300">
              Labeled Sample Dataset Fixture — analyzed end-to-end by DERIVERA D1–D8 engines (OSV mode:{' '}
              <span className="font-mono text-teal-400">{detail.scan.osv_query_mode}</span>).
            </div>
          )}

          <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 rounded-xl bg-[#0D1524] divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
            <div className="p-4">
              <div className="text-xs text-slate-400">Risk Score</div>
              <div className="mt-1 font-mono text-xl font-semibold text-white tabular-nums">
                {detail.scan.risk_score}/100
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-400">Files Inspected</div>
              <div className="mt-1 font-mono text-xl font-semibold text-white tabular-nums">
                {detail.scan.total_files}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-400">Components</div>
              <div className="mt-1 font-mono text-xl font-semibold text-white tabular-nums">
                {detail.scan.total_components}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-400">Vulnerabilities</div>
              <div className="mt-1 font-mono text-xl font-semibold text-orange-400 tabular-nums">
                {detail.scan.vuln_count}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-400">Secrets & Threats</div>
              <div className="mt-1 font-mono text-xl font-semibold text-red-400 tabular-nums">
                {detail.scan.secrets_count + detail.scan.malicious_indicators}
              </div>
            </div>
          </div>

          <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-5">
            <div className="text-xs font-medium text-slate-400 mb-3">DERIVERA Engine Execution Telemetry (ms)</div>
            <div className="grid grid-cols-4 sm:grid-cols-8 gap-3">
              {['D1', 'D2', 'D3', 'D4', 'D5', 'D6', 'D7', 'D8'].map((eng) => (
                <div key={eng} className="p-2.5 rounded-lg bg-[#060B14] border border-slate-800 text-center">
                  <div className="font-mono text-xs text-teal-400">{eng}</div>
                  <div className="mt-1 font-mono text-xs text-slate-200 tabular-nums">
                    {timings[eng] ?? 0}ms
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold text-white">
                Normalized Findings ({detail.findings.length})
              </h2>
              <Link to="/reports" className="text-xs text-teal-400 hover:text-teal-300">
                Generate Evidence Report
              </Link>
            </div>
            {detail.findings.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No security findings were triggered in this scan.
              </div>
            ) : (
              <div className="divide-y divide-slate-800/70">
                {detail.findings.map((f) => (
                  <div key={f.id} className="p-5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <SeverityLabel severity={f.severity} />
                        <span className="font-mono text-xs text-teal-400">{f.engine}</span>
                        <span className="text-sm font-medium text-white">{f.title}</span>
                      </div>
                      <span className="font-mono text-xs text-slate-500">
                        {f.cve_id || f.osv_id || f.file_path}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">{f.description}</p>
                    {f.remediation && (
                      <div className="text-xs text-slate-300 pt-1">
                        <span className="text-slate-500">Mitigation: </span>
                        {f.remediation}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </ConsoleLayout>
    );
  }

  return (
    <ConsoleLayout title="Scan Results" breadcrumb="QRYVEXA / Scan History">
      {error && (
        <div className="mb-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}
      <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading scan history...</div>
        ) : scans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No scans executed yet.{' '}
            <Link to="/projects" className="text-teal-400 hover:text-teal-300">
              Upload a project or run the Sample Dataset Fixture
            </Link>
            .
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800/80">
                <tr>
                  <th className="py-3 px-4 font-medium">Project</th>
                  <th className="py-3 px-4 font-medium">Artifact</th>
                  <th className="py-3 px-4 font-medium text-right">Components</th>
                  <th className="py-3 px-4 font-medium text-right">Vulns</th>
                  <th className="py-3 px-4 font-medium text-right">Risk Score</th>
                  <th className="py-3 px-4 font-medium">Level</th>
                  <th className="py-3 px-4 font-medium text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/25">
                    <td className="py-3 px-4 font-medium text-white">{s.project_name}</td>
                    <td className="py-3 px-4 text-slate-400">
                      {s.source_label} · {s.osv_query_mode}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums">{s.total_components}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums">{s.vuln_count}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-white">{s.risk_score}/100</td>
                    <td className="py-3 px-4">
                      <SeverityLabel severity={s.risk_level} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/scans/${s.id}`}
                        className="inline-flex items-center gap-1 text-teal-400 hover:text-teal-300"
                      >
                        <span>Open</span>
                        <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </ConsoleLayout>
  );
}
