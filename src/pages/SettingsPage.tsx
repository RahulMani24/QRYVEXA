import { useEffect, useState, type FormEvent } from 'react';
import { Save } from 'lucide-react';
import { ConsoleLayout } from '../components/ConsoleLayout.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { apiFetch } from '../lib/api.ts';

interface ScannerSettings {
  osvLiveEnabled: boolean;
  maxUploadMb: number;
  maxArchiveFiles: number;
  maxDecompressedMb: number;
  ollamaBaseUrl: string;
  ollamaModel: string;
  aiExplanationMode: 'auto' | 'gemini' | 'ollama' | 'deterministic';
  requireApprovalForBaselineUpdate: boolean;
  requireApprovalForIncidentRemediation: boolean;
}

export function SettingsPage() {
  const { user } = useAuth();
  const [settings, setSettings] = useState<ScannerSettings | null>(null);
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');
  const [error, setError] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [pwMsg, setPwMsg] = useState('');

  useEffect(() => {
    apiFetch<{ settings: ScannerSettings; capabilities: { geminiConfigured: boolean } }>('/api/settings')
      .then((res) => {
        setSettings(res.settings);
        setGeminiConfigured(res.capabilities.geminiConfigured);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load settings.'));
  }, []);

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setError('');
    setSaveMsg('');
    try {
      const res = await apiFetch<{ settings: ScannerSettings }>('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(settings),
      });
      setSettings(res.settings);
      setSaveMsg('Scanner and defense configuration updated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings.');
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setPwMsg('');
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setPwMsg('Password updated successfully.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update password.');
    }
  };

  return (
    <ConsoleLayout title="Settings & Configuration" breadcrumb="QRYVEXA / System Policies">
      {error && (
        <div className="mb-6 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-200">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-6">
        <form
          onSubmit={handleSaveSettings}
          className="lg:col-span-7 rounded-xl bg-[#0D1524] border border-slate-800 p-6 space-y-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-semibold text-white">DERIVERA Scanner & AI Policy</h2>
            <span className="text-xs text-slate-400">
              {user?.role === 'admin' ? 'Admin Editable' : 'Read-only (Analyst)'}
            </span>
          </div>

          {settings && (
            <>
              <div className="grid sm:grid-cols-3 gap-4">
                <div>
                  <label htmlFor="set-upload-mb" className="block text-xs text-slate-400 mb-1">
                    Max Upload (MB)
                  </label>
                  <input
                    id="set-upload-mb"
                    type="number"
                    min={1}
                    max={50}
                    disabled={user?.role !== 'admin'}
                    value={settings.maxUploadMb}
                    onChange={(e) => setSettings({ ...settings, maxUploadMb: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white font-mono"
                  />
                </div>
                <div>
                  <label htmlFor="set-files" className="block text-xs text-slate-400 mb-1">
                    Max Archive Entries
                  </label>
                  <input
                    id="set-files"
                    type="number"
                    min={50}
                    max={5000}
                    disabled={user?.role !== 'admin'}
                    value={settings.maxArchiveFiles}
                    onChange={(e) => setSettings({ ...settings, maxArchiveFiles: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white font-mono"
                  />
                </div>
                <div>
                  <label htmlFor="set-decomp-mb" className="block text-xs text-slate-400 mb-1">
                    Max Decompressed (MB)
                  </label>
                  <input
                    id="set-decomp-mb"
                    type="number"
                    min={5}
                    max={200}
                    disabled={user?.role !== 'admin'}
                    value={settings.maxDecompressedMb}
                    onChange={(e) => setSettings({ ...settings, maxDecompressedMb: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white font-mono"
                  />
                </div>
              </div>

              <div className="grid sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="set-ai-mode" className="block text-xs text-slate-400 mb-1">
                    Report Synthesis Mode
                  </label>
                  <select
                    id="set-ai-mode"
                    disabled={user?.role !== 'admin'}
                    value={settings.aiExplanationMode}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        aiExplanationMode: e.target.value as ScannerSettings['aiExplanationMode'],
                      })
                    }
                    className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
                  >
                    <option value="auto">Auto (Server AI → Ollama → Deterministic)</option>
                    <option value="gemini">Server Gemini ({geminiConfigured ? 'Ready' : 'No Key'})</option>
                    <option value="ollama">Local Ollama (127.0.0.1)</option>
                    <option value="deterministic">Deterministic Evidence Only</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="set-ollama" className="block text-xs text-slate-400 mb-1">
                    Local Ollama URL
                  </label>
                  <input
                    id="set-ollama"
                    type="text"
                    disabled={user?.role !== 'admin'}
                    value={settings.ollamaBaseUrl}
                    onChange={(e) => setSettings({ ...settings, ollamaBaseUrl: e.target.value })}
                    className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white font-mono"
                  />
                </div>
              </div>

              <div className="space-y-2.5 pt-2">
                <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={user?.role !== 'admin'}
                    checked={settings.osvLiveEnabled}
                    onChange={(e) => setSettings({ ...settings, osvLiveEnabled: e.target.checked })}
                    className="accent-teal-400"
                  />
                  <span>Enable live OSV.dev vulnerability lookups by default</span>
                </label>

                <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={user?.role !== 'admin'}
                    checked={settings.requireApprovalForIncidentRemediation}
                    onChange={(e) =>
                      setSettings({ ...settings, requireApprovalForIncidentRemediation: e.target.checked })
                    }
                    className="accent-teal-400"
                  />
                  <span>Require explicit analyst approval note before closing incidents</span>
                </label>
              </div>

              {saveMsg && <div className="text-xs text-emerald-400">{saveMsg}</div>}

              {user?.role === 'admin' && (
                <button
                  type="submit"
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300"
                >
                  <Save className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Save Configuration</span>
                </button>
              )}
            </>
          )}
        </form>

        <form
          onSubmit={handleChangePassword}
          className="lg:col-span-5 rounded-xl bg-[#0D1524] border border-slate-800 p-6 space-y-4 h-fit"
        >
          <h2 className="font-display text-base font-semibold text-white">Account Security</h2>
          <div>
            <label htmlFor="cur-pw" className="block text-xs text-slate-400 mb-1">
              Current Password
            </label>
            <input
              id="cur-pw"
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
            />
          </div>
          <div>
            <label htmlFor="new-pw" className="block text-xs text-slate-400 mb-1">
              New Password (min 8 chars)
            </label>
            <input
              id="new-pw"
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#060B14] border border-slate-700 rounded-lg text-white"
            />
          </div>
          {pwMsg && <div className="text-xs text-emerald-400">{pwMsg}</div>}
          <button
            type="submit"
            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 rounded-lg hover:bg-cyan-300"
          >
            Update Password
          </button>
        </form>
      </div>
    </ConsoleLayout>
  );
}
