import { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch } from '../lib/api.ts';

interface IncidentRow {
  id: string;
  project_name: string;
  title: string;
  severity: string;
  status: string;
  recommended_action: string;
  approved_action: string;
  approval_by: string;
  approval_at: string | null;
  created_at: string;
}

export function IncidentsPage() {
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [approvalText, setApprovalText] = useState('');
  const [nextStatus, setNextStatus] = useState<'INVESTIGATING' | 'MITIGATED' | 'RESOLVED'>('MITIGATED');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ incidents: IncidentRow[] }>('/api/incidents');
      setIncidents(res.incidents);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleUpdate = async (id: string) => {
    setError('');
    try {
      await apiFetch(`/api/incidents/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus,
          approvedAction: approvalText,
        }),
      });
      setActiveId(null);
      setApprovalText('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update incident.');
    }
  };

  return (
    <ConsoleLayout title="Incident Management" breadcrumb="QRYVEXA / DERIVERA D8 · Approval-Gated Response">
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      <div className="mb-6 p-4 rounded-xl bg-[#0D1524] border border-slate-800 text-xs text-slate-300">
        QRYVEXA never auto-deletes or modifies uploaded source artifacts. Resolving or mitigating an incident requires
        recording an explicit analyst-approved action summary.
      </div>

      <div className="space-y-4">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading security incidents...</div>
        ) : incidents.length === 0 ? (
          <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-8 text-center text-xs text-slate-400">
            No security incidents currently open. Critical and High findings automatically create incidents here.
          </div>
        ) : (
          incidents.map((inc) => (
            <div key={inc.id} className="rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <SeverityLabel severity={inc.severity} />
                  <span className="text-sm font-semibold text-white">{inc.title}</span>
                </div>
                <div className="flex items-center gap-3 text-xs">
                  <span className="text-slate-400">{inc.project_name}</span>
                  <span className="font-mono text-teal-400">{inc.status}</span>
                </div>
              </div>

              <div className="text-xs text-slate-300">
                <span className="text-slate-500">Recommended Action: </span>
                {inc.recommended_action}
              </div>

              {inc.approved_action && (
                <div className="text-xs text-emerald-300">
                  Approved by {inc.approval_by}: {inc.approved_action}
                </div>
              )}

              {activeId === inc.id ? (
                <div className="pt-3 border-t border-slate-800 space-y-3">
                  <div className="grid sm:grid-cols-3 gap-3">
                    <select
                      aria-label="Target incident status"
                      value={nextStatus}
                      onChange={(e) => setNextStatus(e.target.value as 'INVESTIGATING' | 'MITIGATED' | 'RESOLVED')}
                      className="px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
                    >
                      <option value="INVESTIGATING">Investigating</option>
                      <option value="MITIGATED">Mitigated (requires approval note)</option>
                      <option value="RESOLVED">Resolved (requires approval note)</option>
                    </select>
                    <input
                      type="text"
                      value={approvalText}
                      onChange={(e) => setApprovalText(e.target.value)}
                      placeholder="Approved remediation summary (e.g. Upgraded lodash to 4.17.21)"
                      className="sm:col-span-2 px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
                    />
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleUpdate(inc.id)}
                      className="px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300"
                    >
                      Confirm & Record Approval
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveId(null)}
                      className="px-3.5 py-1.5 text-xs text-slate-400 hover:text-white"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setActiveId(inc.id);
                      setApprovalText(inc.approved_action || '');
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-teal-400 border border-teal-500/30 rounded-lg hover:bg-teal-500/10"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Review & Approve Response</span>
                  </button>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </ConsoleLayout>
  );
}
