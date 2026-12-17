import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { FlaskConical, FolderPlus, Trash2, Upload } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { SeverityLabel } from '../components/SeverityLabel.tsx';
import { apiFetch } from '../lib/api.ts';

interface ProjectRow {
  id: string;
  name: string;
  description: string;
  ecosystem: string;
  is_sample_fixture: number;
  risk_score: number;
  risk_level: string;
  last_scan_id: string | null;
  updated_at: string;
}

export function ProjectsPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<ProjectRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [ecosystem, setEcosystem] = useState('mixed');
  const [creating, setCreating] = useState(false);

  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [runningSample, setRunningSample] = useState(false);

  const loadProjects = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ projects: ProjectRow[] }>('/api/projects');
      setProjects(res.projects);
      if (res.projects.length > 0 && !selectedProjectId) {
        setSelectedProjectId(res.projects[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadProjects();
  }, []);

  const handleCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setCreating(true);
    try {
      const res = await apiFetch<{ project: ProjectRow }>('/api/projects', {
        method: 'POST',
        body: JSON.stringify({ name, description, ecosystem }),
      });
      setName('');
      setDescription('');
      setSelectedProjectId(res.project.id);
      await loadProjects();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setCreating(false);
    }
  };

  const handleUploadScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || !uploadFile) {
      setError('Select a target project and choose a .zip archive or manifest file.');
      return;
    }
    setError('');
    setUploading(true);
    try {
      const form = new FormData();
      form.append('archive', uploadFile);
      const res = await apiFetch<{ scan: { scanId: string } }>(
        `/api/projects/${selectedProjectId}/scan-upload`,
        { method: 'POST', body: form }
      );
      navigate(`/scans/${res.scan.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload scan failed.');
      setUploading(false);
    }
  };

  const handleRunSample = async () => {
    setError('');
    setRunningSample(true);
    try {
      const res = await apiFetch<{ scan: { scanId: string } }>('/api/projects/sample-fixture/scan', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      navigate(`/scans/${res.scan.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sample scan failed.');
      setRunningSample(false);
    }
  };

  const handleDeleteProject = async (id: string) => {
    setError('');
    try {
      await apiFetch(`/api/projects/${id}`, { method: 'DELETE' });
      await loadProjects();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete project.');
    }
  };

  return (
    <ConsoleLayout
      title="Projects & Artifact Upload"
      breadcrumb="QRYVEXA / Software Inventory"
      actions={
        <button
          type="button"
          onClick={handleRunSample}
          disabled={runningSample}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1524] border border-slate-700 rounded-lg hover:border-teal-500/60 transition-colors whitespace-nowrap shrink-0"
        >
          <FlaskConical className="w-3.5 h-3.5 text-teal-400" aria-hidden="true" />
          <span>{runningSample ? 'Scanning Fixture...' : 'Scan Sample Fixture'}</span>
        </button>
      }
    >
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-6 mb-8">
        {/* Create Project */}
        <form
          onSubmit={handleCreateProject}
          className="lg:col-span-5 rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <FolderPlus className="w-4 h-4 text-teal-400" aria-hidden="true" />
            <span>Register Software Project</span>
          </div>

          <div>
            <label htmlFor="proj-name" className="block text-xs text-slate-400 mb-1">
              Project Name
            </label>
            <input
              id="proj-name"
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Payment Gateway API"
              className="w-full px-3 py-2 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="proj-eco" className="block text-xs text-slate-400 mb-1">
                Primary Ecosystem
              </label>
              <select
                id="proj-eco"
                value={ecosystem}
                onChange={(e) => setEcosystem(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
              >
                <option value="mixed">Mixed / Polyglot</option>
                <option value="npm">Node.js (npm)</option>
                <option value="PyPI">Python (PyPI)</option>
                <option value="Go">Go Modules</option>
                <option value="crates.io">Rust (Cargo)</option>
                <option value="Maven">Java (Maven)</option>
              </select>
            </div>
            <div>
              <label htmlFor="proj-desc" className="block text-xs text-slate-400 mb-1">
                Scope Note
              </label>
              <input
                id="proj-desc"
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Service or module"
                className="w-full px-3 py-2 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={creating}
            className="w-full px-4 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 transition-colors"
          >
            {creating ? 'Creating...' : 'Create Project'}
          </button>
        </form>

        {/* Safe Artifact Upload */}
        <form
          onSubmit={handleUploadScan}
          className="lg:col-span-7 rounded-xl bg-[#0D1524] border border-slate-800 p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Upload className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <span>Safe Project Archive or Manifest Upload</span>
            </div>
            <span className="text-[11px] text-slate-500">Zero-execution · Traversal & bomb guarded</span>
          </div>

          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="upload-proj" className="block text-xs text-slate-400 mb-1">
                Target Project
              </label>
              <select
                id="upload-proj"
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
              >
                <option value="">Select a project...</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="upload-file" className="block text-xs text-slate-400 mb-1">
                Archive (.zip) or Manifest
              </label>
              <input
                id="upload-file"
                type="file"
                accept=".zip,.json,.txt,.toml,.mod,.xml,.yaml,.yml,.lock"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-medium file:bg-slate-800 file:text-slate-200 hover:file:bg-slate-700"
              />
            </div>
          </div>

          <p className="text-xs text-slate-400">
            Supports <span className="font-mono text-slate-300">.zip</span> repositories and standalone manifests
            (<span className="font-mono text-slate-300">package.json</span>,{' '}
            <span className="font-mono text-slate-300">package-lock.json</span>,{' '}
            <span className="font-mono text-slate-300">requirements.txt</span>,{' '}
            <span className="font-mono text-slate-300">go.mod</span>,{' '}
            <span className="font-mono text-slate-300">Cargo.toml</span>,{' '}
            <span className="font-mono text-slate-300">Dockerfile</span>). Re-uploading to an existing project triggers
            D4 SHA-256 baseline comparison.
          </p>

          <button
            type="submit"
            disabled={uploading || !selectedProjectId || !uploadFile}
            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 rounded-lg hover:bg-cyan-300 disabled:opacity-50 transition-colors"
          >
            {uploading ? 'Running DERIVERA D1-D8 Engines...' : 'Upload & Run DERIVERA Scan'}
          </button>
        </form>
      </div>

      {/* Projects Table */}
      <div className="rounded-xl bg-[#0D1524] border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-white">Registered Projects</h2>
          <span className="text-xs text-slate-500 tabular-nums">{projects.length} total</span>
        </div>
        {loading ? (
          <div className="p-6 text-xs text-slate-400">Loading projects...</div>
        ) : projects.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No projects created yet. Register a project above or scan the Sample Dataset Fixture.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800/80">
                <tr>
                  <th className="py-3 px-4 font-medium">Project</th>
                  <th className="py-3 px-4 font-medium">Ecosystem</th>
                  <th className="py-3 px-4 font-medium text-right">Risk Score</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {projects.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-800/25">
                    <td className="py-3 px-4">
                      <Link to={`/projects/${p.id}`} className="font-medium text-white hover:text-teal-400">
                        {p.name}
                      </Link>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {p.is_sample_fixture ? 'Sample Dataset Fixture · ' : ''}
                        {p.description || 'Uploaded artifact target'}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{p.ecosystem}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-white">
                      {p.last_scan_id ? `${p.risk_score}/100` : 'Unscanned'}
                    </td>
                    <td className="py-3 px-4">
                      <SeverityLabel severity={p.risk_level} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-3">
                        <Link to={`/projects/${p.id}`} className="text-teal-400 hover:text-teal-300">
                          Overview
                        </Link>
                        {p.last_scan_id && (
                          <Link to={`/scans/${p.last_scan_id}`} className="text-cyan-400 hover:text-cyan-300">
                            Latest Scan
                          </Link>
                        )}
                        <button
                          type="button"
                          onClick={() => handleDeleteProject(p.id)}
                          className="text-slate-500 hover:text-red-400 p-1"
                          aria-label={`Delete ${p.name}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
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
