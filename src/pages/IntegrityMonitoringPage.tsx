import { useEffect, useState } from 'react';
import { CheckCircle2 } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch } from '../lib/api.ts';

interface BaselineRow {
  id: string;
  project_name: string;
  file_path: string;
  sha256: string;
  file_size: number;
  cosign_verified: number;
  baseline_status: string;
  previous_sha256: string;
  recorded_at: string;
}

export function IntegrityMonitoringPage() {
  const [rows, setRows] = useState<BaselineRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [approvingId, setApprovingId] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ baselines: BaselineRow[] }>('/api/integrity');
      setRows(res.baselines);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleApproveBaseline = async (id: string) => {
    setApprovingId(id);
    try {
      await apiFetch(`/api/integrity/${id}/approve`, { method: 'POST' });
      await load();
    } finally {
      setApprovingId(null);
    }
  };

  return (
    <ConsoleLayout title="Integrity Monitoring" breadcrumb="QRYVEXA / DERIVERA D4 · SHA-256 & Cosign">
      <div className="mb-6 p-4 rounded-xl bg-[#0D1524] border border-slate-800 text-xs text-slate-300">
        DERIVERA D4 computes SHA-256 digests for every ingested file and compares revisions against the previous trusted
        baseline. Modified files remain flagged until explicitly approved by an authorized analyst.
      </div>

      <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading SHA-256 integrity records...</div>
        ) : rows.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No integrity baselines recorded yet. Scan a project to establish initial SHA-256 digests.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4 font-medium">Project</th>
                  <th className="py-3 px-4 font-medium">Artifact Path</th>
                  <th className="py-3 px-4 font-medium">SHA-256 Digest</th>
                  <th className="py-3 px-4 font-medium">Baseline Status</th>
                  <th className="py-3 px-4 font-medium text-right">Approval</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {rows.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/25">
                    <td className="py-3 px-4 text-slate-300">{r.project_name}</td>
                    <td className="py-3 px-4 font-mono text-white">{r.file_path}</td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                      {r.sha256.slice(0, 24)}...
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`text-xs font-medium ${
                          r.baseline_status === 'MODIFIED'
                            ? 'text-red-400'
                            : r.baseline_status === 'ADDED'
                              ? 'text-amber-400'
                              : 'text-emerald-400'
                        }`}
                      >
                        {r.baseline_status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      {r.baseline_status === 'MODIFIED' || r.baseline_status === 'ADDED' ? (
                        <button
                          type="button"
                          disabled={approvingId === r.id}
                          onClick={() => handleApproveBaseline(r.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-950 bg-teal-400 rounded hover:bg-teal-300"
                        >
                          <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                          <span>{approvingId === r.id ? 'Approving...' : 'Approve Baseline'}</span>
                        </button>
                      ) : (
                        <span className="text-slate-500">Trusted</span>
                      )}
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
