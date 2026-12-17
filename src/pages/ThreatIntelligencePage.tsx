import { useEffect, useState } from 'react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch } from '../lib/api.ts';

interface ThreatFinding {
  id: string;
  project_name: string;
  engine: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  file_path: string;
  line_number: number;
  evidence_json: string;
  remediation: string;
}

export function ThreatIntelligencePage() {
  const [findings, setFindings] = useState<ThreatFinding[]>([]);
  const [catFilter, setCatFilter] = useState<string>('ALL');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<{ findings: ThreatFinding[] }>('/api/findings')
      .then((res) => {
        setFindings(res.findings.filter((f) => f.category !== 'vulnerability'));
      })
      .finally(() => setLoading(false));
  }, []);

  const visible = findings.filter((f) => catFilter === 'ALL' || f.category === catFilter);

  return (
    <ConsoleLayout title="Threat Intelligence" breadcrumb="QRYVEXA / DERIVERA D6">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1524] border border-slate-800 rounded-lg w-fit mb-6">
        {[
          { key: 'ALL', label: 'All Indicators' },
          { key: 'secret_exposure', label: 'Exposed Secrets' },
          { key: 'malicious_indicator', label: 'Malicious & Typosquat' },
          { key: 'misconfiguration', label: 'Misconfigurations' },
          { key: 'integrity_violation', label: 'Integrity Drift' },
        ].map((tab) => (
          <button
            key={tab.key}
            type="button"
            onClick={() => setCatFilter(tab.key)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              catFilter === tab.key ? 'bg-teal-400 text-slate-950' : 'text-slate-400 hover:text-white'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      <div className="space-y-4">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading threat detection alerts...</div>
        ) : visible.length === 0 ? (
          <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-8 text-center text-xs text-slate-400">
            No threat indicators recorded for this category.
          </div>
        ) : (
          visible.map((f) => (
            <div key={f.id} className="rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <SeverityLabel severity={f.severity} />
                  <span className="font-mono text-xs text-teal-400">{f.engine}</span>
                  <h2 className="text-sm font-semibold text-white">{f.title}</h2>
                </div>
                <span className="text-xs text-slate-500">
                  {f.project_name} · {f.file_path}
                  {f.line_number ? `:${f.line_number}` : ''}
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">{f.description}</p>
              <pre className="p-3 rounded-lg bg-[#060B14] border border-slate-800 text-[11px] font-mono text-slate-400 overflow-x-auto">
                {JSON.stringify(JSON.parse(f.evidence_json || '{}'), null, 2)}
              </pre>
              <div className="text-xs text-slate-300">
                <span className="text-slate-500">Recommended Defense: </span>
                {f.remediation}
              </div>
            </div>
          ))
        )}
      </div>
    </ConsoleLayout>
  );
}
