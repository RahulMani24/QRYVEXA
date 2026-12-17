import { useEffect, useState } from 'react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch } from '../lib/api.ts';

interface AuditRow {
  id: string;
  user_email: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details_json: string;
  created_at: string;
}

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditRow[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<{ logs: AuditRow[] }>('/api/audit-logs')
      .then((res) => setLogs(res.logs))
      .finally(() => setLoading(false));
  }, []);

  return (
    <ConsoleLayout title="Audit Logs" breadcrumb="QRYVEXA / Governance Ledger">
      <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading audit history...</div>
        ) : logs.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">No audit events recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4 font-medium">Timestamp</th>
                  <th className="py-3 px-4 font-medium">Actor</th>
                  <th className="py-3 px-4 font-medium">Event Action</th>
                  <th className="py-3 px-4 font-medium">Resource</th>
                  <th className="py-3 px-4 font-medium">Context</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {logs.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-800/25">
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-slate-200">{l.user_email || 'system'}</td>
                    <td className="py-3 px-4 font-mono text-teal-400">{l.action}</td>
                    <td className="py-3 px-4 text-slate-300">
                      {l.resource_type} {l.resource_id ? `· ${l.resource_id.slice(0, 8)}` : ''}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-500 max-w-xs truncate">
                      {l.details_json}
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
