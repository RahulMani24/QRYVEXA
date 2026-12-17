import { useEffect, useState, type FormEvent } from 'react';
import { FileDown, Sparkles } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch } from '../lib/api.ts';

interface ScanOption {
  id: string;
  project_name: string;
  risk_score: number;
  started_at: string;
}

interface ReportRow {
  id: string;
  project_name: string;
  scan_id: string;
  title: string;
  ai_provider: string;
  executive_summary: string;
  evidence_grounded_analysis: string;
  recommendations_json: string;
  generated_by: string;
  created_at: string;
}

export function ReportsPage() {
  const [scans, setScans] = useState<ScanOption[]>([]);
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');

  const load = async () => {
    const [scanRes, repRes] = await Promise.all([
      apiFetch<{ scans: ScanOption[] }>('/api/scans'),
      apiFetch<{ reports: ReportRow[] }>('/api/reports'),
    ]);
    setScans(scanRes.scans);
    if (scanRes.scans[0] && !selectedScanId) {
      setSelectedScanId(scanRes.scans[0].id);
    }
    setReports(repRes.reports);
  };

  useEffect(() => {
    void load();
  }, []);

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedScanId) return;
    setGenerating(true);
    setError('');
    try {
      await apiFetch('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ scanId: selectedScanId }),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleExportMarkdown = (r: ReportRow) => {
    const recs = JSON.parse(r.recommendations_json || '[]') as Array<{
      priority: string;
      action: string;
      linkedFindingIds: string[];
    }>;
    const md = [
      `# ${r.title}`,
      `Generated: ${r.created_at} · Analyst: ${r.generated_by} · Engine: ${r.ai_provider}`,
      '',
      '## Executive Summary',
      r.executive_summary,
      '',
      '## Evidence-Grounded Analysis',
      r.evidence_grounded_analysis,
      '',
      '## Prioritized Recommendations',
      ...recs.map((rec, i) => `${i + 1}. **[${rec.priority}]** ${rec.action}`),
    ].join('\n');

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `qryvexa-report-${r.id.slice(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <ConsoleLayout title="Security Reports" breadcrumb="QRYVEXA / DERIVERA D8 · Evidence-Grounded Synthesis">
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      <form
        onSubmit={handleGenerate}
        className="rounded-xl bg-[#0D1524] border border-slate-800 p-5 mb-6 flex flex-wrap items-end gap-4"
      >
        <div className="flex-1 min-w-[240px]">
          <label htmlFor="rep-scan" className="block text-xs text-slate-400 mb-1.5">
            Source Scan Evidence
          </label>
          <select
            id="rep-scan"
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="w-full px-3.5 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
          >
            {scans.length === 0 ? (
              <option value="">No completed scans available</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.project_name} · Risk {s.risk_score}/100 ({new Date(s.started_at).toLocaleDateString()})
                </option>
              ))
            )}
          </select>
        </div>

        <button
          type="submit"
          disabled={generating || !selectedScanId}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 disabled:opacity-50"
        >
          <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{generating ? 'Synthesizing Report...' : 'Generate Evidence Report'}</span>
        </button>
      </form>

      <div className="space-y-6">
        {reports.length === 0 ? (
          <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-8 text-center text-xs text-slate-400">
            No security reports generated yet. Select a completed scan above to synthesize an evidence-grounded report.
          </div>
        ) : (
          reports.map((r) => {
            const recs = JSON.parse(r.recommendations_json || '[]') as Array<{
              priority: string;
              action: string;
              linkedFindingIds: string[];
            }>;
            return (
              <article key={r.id} className="rounded-xl bg-[#0D1524] border border-slate-800 p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                  <div>
                    <h2 className="font-display text-base font-semibold text-white">{r.title}</h2>
                    <div className="mt-1 text-xs text-slate-500">
                      {new Date(r.created_at).toLocaleString()} · Synthesizer: {r.ai_provider} · {r.generated_by}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleExportMarkdown(r)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#060B14] border border-slate-700 rounded-lg hover:border-teal-500/60"
                  >
                    <FileDown className="w-3.5 h-3.5 text-teal-400" aria-hidden="true" />
                    <span>Export Markdown</span>
                  </button>
                </div>

                <div>
                  <h3 className="text-xs font-medium text-teal-400 mb-1">Executive Summary</h3>
                  <p className="text-xs text-slate-200 leading-relaxed">{r.executive_summary}</p>
                </div>

                <div>
                  <h3 className="text-xs font-medium text-teal-400 mb-1">Evidence-Grounded Analysis</h3>
                  <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                    {r.evidence_grounded_analysis}
                  </p>
                </div>

                {recs.length > 0 && (
                  <div>
                    <h3 className="text-xs font-medium text-teal-400 mb-2">Prioritized Remediation</h3>
                    <div className="space-y-2">
                      {recs.map((rec, idx) => (
                        <div key={idx} className="p-3 rounded-lg bg-[#060B14] border border-slate-800 text-xs">
                          <span className="font-mono text-amber-400 mr-2">[{rec.priority}]</span>
                          <span className="text-slate-200">{rec.action}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>
    </ConsoleLayout>
  );
}
