import { useEffect, useMemo, useState } from 'react';
import { FileDown, Search } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch, downloadProtectedFile } from '../lib/api.ts';

interface SbomHeader {
  id: string;
  scan_id: string;
  project_id: string;
  project_name: string;
  format: string;
  spec_version: string;
  serial_number: string;
  component_count: number;
  created_at: string;
}

interface ComponentRow {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  purl: string;
  dependency_type: string;
  manifest_file: string;
  license: string;
  provenance_status: string;
}

export function SbomExplorerPage() {
  const [sboms, setSboms] = useState<SbomHeader[]>([]);
  const [components, setComponents] = useState<ComponentRow[]>([]);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [depFilter, setDepFilter] = useState<'all' | 'direct' | 'transitive' | 'dev'>('all');
  const [loading, setLoading] = useState(true);

  const loadSbom = async (projectId?: string) => {
    setLoading(true);
    try {
      const q = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
      const res = await apiFetch<{
        sboms: SbomHeader[];
        activeScanId: string | null;
        components: ComponentRow[];
      }>(`/api/sboms${q}`);
      setSboms(res.sboms);
      setActiveScanId(res.activeScanId);
      setComponents(res.components);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadSbom();
  }, []);

  const filtered = useMemo(() => {
    return components.filter((c) => {
      if (depFilter !== 'all' && c.dependency_type !== depFilter) return false;
      if (!search.trim()) return true;
      const q = search.toLowerCase();
      return c.name.toLowerCase().includes(q) || c.purl.toLowerCase().includes(q);
    });
  }, [components, depFilter, search]);

  return (
    <ConsoleLayout
      title="SBOM Explorer"
      breadcrumb="QRYVEXA / DERIVERA D2 · CycloneDX 1.5"
      actions={
        activeScanId ? (
          <button
            type="button"
            onClick={() => downloadProtectedFile(`/api/sboms/${activeScanId}/export`, `cyclonedx-${activeScanId}.json`)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300"
          >
            <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Download CycloneDX JSON</span>
          </button>
        ) : undefined
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Select SBOM project"
            onChange={(e) => void loadSbom(e.target.value)}
            className="px-3 py-2 text-xs bg-[#0D1524] border border-slate-800 rounded-lg text-white"
          >
            {sboms.map((s) => (
              <option key={s.id} value={s.project_id}>
                {s.project_name} · {s.component_count} components
              </option>
            ))}
          </select>

          <div className="relative min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search component or PURL..."
              className="w-full pl-8 pr-3 py-2 text-xs bg-[#0D1524] border border-slate-800 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#0D1524] border border-slate-800 rounded-lg">
          {(['all', 'direct', 'transitive', 'dev'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setDepFilter(t)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                depFilter === t ? 'bg-teal-400 text-slate-950' : 'text-slate-400 hover:text-white'
              }`}
            >
              {t.charAt(0).toUpperCase() + t.slice(1)}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading CycloneDX component inventory...</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No SBOM components found. Scan a project or Sample Dataset Fixture to generate CycloneDX 1.5 inventories.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4 font-medium">Component</th>
                  <th className="py-3 px-4 font-medium">Version</th>
                  <th className="py-3 px-4 font-medium">Ecosystem</th>
                  <th className="py-3 px-4 font-medium">Scope</th>
                  <th className="py-3 px-4 font-medium">PURL</th>
                  <th className="py-3 px-4 font-medium">License</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filtered.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/25">
                    <td className="py-3 px-4 font-medium text-white">{c.name}</td>
                    <td className="py-3 px-4 font-mono text-teal-400">{c.version}</td>
                    <td className="py-3 px-4 text-slate-300">{c.ecosystem}</td>
                    <td className="py-3 px-4 text-slate-400">{c.dependency_type}</td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400">{c.purl}</td>
                    <td className="py-3 px-4 text-slate-300">{c.license}</td>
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
