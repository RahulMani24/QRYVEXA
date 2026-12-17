import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Play } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { apiFetch } from '../lib/api.ts';

interface ProjectOption {
  id: string;
  name: string;
}

export function ScanConfigPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [projectId, setProjectId] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [osvLiveEnabled, setOsvLiveEnabled] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    apiFetch<{ projects: ProjectOption[] }>('/api/projects')
      .then((res) => {
        setProjects(res.projects);
        if (res.projects[0]) setProjectId(res.projects[0].id);
      })
      .catch(() => {});
  }, []);

  const handleLaunch = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      if (file && projectId) {
        const form = new FormData();
        form.append('archive', file);
        form.append('osvLiveEnabled', String(osvLiveEnabled));
        const res = await apiFetch<{ scan: { scanId: string } }>(
          `/api/projects/${projectId}/scan-upload`,
          { method: 'POST', body: form }
        );
        navigate(`/scans/${res.scan.scanId}`);
      } else {
        const res = await apiFetch<{ scan: { scanId: string } }>('/api/projects/sample-fixture/scan', {
          method: 'POST',
          body: JSON.stringify({ osvLiveEnabled }),
        });
        navigate(`/scans/${res.scan.scanId}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan launch failed.');
      setRunning(false);
    }
  };

  return (
    <ConsoleLayout title="Scan Configuration" breadcrumb="QRYVEXA / DERIVERA Pipeline">
      <form onSubmit={handleLaunch} className="max-w-3xl space-y-6">
        {error && (
          <div className="p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
            {error}
          </div>
        )}

        <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-6 space-y-5">
          <h2 className="font-display text-base font-semibold text-white">Target & Advisory Configuration</h2>

          <div>
            <label htmlFor="cfg-proj" className="block text-xs text-slate-400 mb-1.5">
              Target Project (leave file empty to run Sample Dataset Fixture)
            </label>
            <select
              id="cfg-proj"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white"
            >
              <option value="">Sample Dataset Fixture</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="cfg-file" className="block text-xs text-slate-400 mb-1.5">
              Source Archive (.zip) or Manifest File
            </label>
            <input
              id="cfg-file"
              type="file"
              accept=".zip,.json,.txt,.toml,.mod,.xml,.yaml,.yml,.lock"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="w-full text-xs text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-medium file:bg-slate-800 file:text-slate-200"
            />
          </div>

          <label className="flex items-start gap-3 pt-2 cursor-pointer">
            <input
              type="checkbox"
              checked={osvLiveEnabled}
              onChange={(e) => setOsvLiveEnabled(e.target.checked)}
              className="mt-0.5 accent-teal-400"
            />
            <div>
              <div className="text-sm font-medium text-white">Enable Live OSV.dev Vulnerability Correlation (D3)</div>
              <div className="text-xs text-slate-400 mt-0.5">
                Queries the public OSV.dev batch endpoint for exact package versions. Disable for strictly offline local demonstration.
              </div>
            </div>
          </label>
        </div>

        <div className="rounded-xl bg-[#0D1524] border border-slate-800 p-6">
          <h3 className="font-display text-sm font-semibold text-white mb-3">Active DERIVERA Pipeline Stages</h3>
          <div className="grid sm:grid-cols-2 gap-3 text-xs text-slate-300">
            <div>D1 · Manifest & Lockfile Discovery</div>
            <div>D2 · CycloneDX 1.5 SBOM Generation</div>
            <div>D3 · OSV.dev Advisory Lookup</div>
            <div>D4 · SHA-256 & Cosign Integrity</div>
            <div>D5 · Transitive Graph Analysis</div>
            <div>D6 · Secrets, Lifecycle & Typosquatting</div>
            <div>D7 · Deduplicated Risk Scoring</div>
            <div>D8 · Incident & Remediation Workflow</div>
          </div>
        </div>

        <button
          type="submit"
          disabled={running}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 disabled:opacity-50"
        >
          <Play className="w-4 h-4" aria-hidden="true" />
          <span>{running ? 'Executing DERIVERA Engines...' : 'Execute DERIVERA Scan'}</span>
        </button>
      </form>
    </ConsoleLayout>
  );
}
