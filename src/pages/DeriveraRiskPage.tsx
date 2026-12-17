import { useEffect, useState } from 'react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch } from '../lib/api.ts';

interface AssessmentRow {
  id: string;
  scan_id: string;
  project_name: string;
  is_sample_fixture: number;
  osv_query_mode: string;
  overall_score: number;
  risk_level: string;
  raw_finding_count: number;
  deduplicated_finding_count: number;
  breakdown_json: string;
  top_factors_json: string;
  summary: string;
  created_at: string;
}

export function DeriveraRiskPage() {
  const [assessments, setAssessments] = useState<AssessmentRow[]>([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<{ assessments: AssessmentRow[] }>('/api/derivera')
      .then((res) => setAssessments(res.assessments))
      .finally(() => setLoading(false));
  }, []);

  const current = assessments[selectedIdx];
  const breakdown: Array<{ pillar: string; engine: string; score: number; maxScore: number }> = current
    ? JSON.parse(current.breakdown_json || '[]')
    : [];
  const topFactors: Array<{ id: string; engine: string; severity: string; title: string; remediation: string }> = current
    ? JSON.parse(current.top_factors_json || '[]')
    : [];

  return (
    <ConsoleLayout title="DERIVERA Risk Intelligence" breadcrumb="QRYVEXA / DERIVERA D7 · Explainable Scoring">
      {loading ? (
        <div className="p-6 text-xs text-slate-400">Loading DERIVERA D7 assessments...</div>
      ) : !current ? (
        <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-8 text-center text-xs text-slate-400">
          No DERIVERA risk assessments computed yet. Run a scan to generate an explainable risk breakdown.
        </div>
      ) : (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <select
              aria-label="Select assessment"
              value={selectedIdx}
              onChange={(e) => setSelectedIdx(Number(e.target.value))}
              className="px-3.5 py-2 text-xs bg-[#0D1524] border border-slate-800 rounded-lg text-white"
            >
              {assessments.map((a, idx) => (
                <option key={a.id} value={idx}>
                  {a.project_name} · {a.overall_score}/100 ({new Date(a.created_at).toLocaleDateString()})
                </option>
              ))}
            </select>

            <div className="text-xs text-slate-400">
              Deduplication Audit:{' '}
              <span className="font-mono text-white tabular-nums">{current.raw_finding_count}</span> raw signals →{' '}
              <span className="font-mono text-teal-400 tabular-nums">{current.deduplicated_finding_count}</span>{' '}
              deduplicated factors
            </div>
          </div>

          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 rounded-xl bg-[#0D1524] border border-slate-800 p-6 space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">Composite Risk Index</span>
                <SeverityLabel severity={current.risk_level} />
              </div>
              <div className="font-mono text-4xl font-bold text-white tabular-nums">
                {current.overall_score}
                <span className="text-lg text-slate-500"> / 100</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">{current.summary}</p>
            </div>

            <div className="lg:col-span-7 rounded-xl bg-[#0D1524] border border-slate-800 p-6">
              <h2 className="font-display text-sm font-semibold text-white mb-4">
                Weighted Risk Pillar Contribution
              </h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={breakdown} layout="vertical" margin={{ left: 10, right: 20 }}>
                    <XAxis type="number" domain={[0, 40]} stroke="#64748B" fontSize={11} />
                    <YAxis dataKey="pillar" type="category" width={190} stroke="#94A3B8" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0B1220', borderColor: '#1E293B', borderRadius: 8, fontSize: 12 }}
                    />
                    <Bar dataKey="score" fill="#14B8A6" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 text-sm font-semibold text-white">
              Prioritized Top Risk Factors
            </div>
            <div className="divide-y divide-slate-800/60">
              {topFactors.map((tf) => (
                <div key={tf.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <SeverityLabel severity={tf.severity} />
                      <span className="font-mono text-xs text-teal-400">{tf.engine}</span>
                      <span className="text-xs font-medium text-white">{tf.title}</span>
                    </div>
                    <div className="mt-1 text-xs text-slate-400">{tf.remediation}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </ConsoleLayout>
  );
}
