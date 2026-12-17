import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, FileCode2, GitFork, Lock, Shield, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

const ENGINES = [
  {
    code: 'D1',
    name: 'Component Intelligence',
    summary: 'Parses npm, PyPI, Go, Cargo, and Maven manifests and lockfiles into direct and transitive inventories.',
  },
  {
    code: 'D2',
    name: 'SBOM Intelligence',
    summary: 'Generates standards-compliant CycloneDX 1.5 JSON software bills of materials with PURLs and hashes.',
  },
  {
    code: 'D3',
    name: 'Vulnerability Intelligence',
    summary: 'Queries the live OSV.dev advisory database to correlate affected package ranges and fixed versions.',
  },
  {
    code: 'D4',
    name: 'Integrity Verification',
    summary: 'Calculates SHA-256 file baselines across scans to flag unauthorized tampering and verify Cosign bundles.',
  },
  {
    code: 'D5',
    name: 'Dependency Risk',
    summary: 'Maps directed dependency chains and isolates transitive paths leading to known vulnerable packages.',
  },
  {
    code: 'D6',
    name: 'Threat Detection',
    summary: 'Detects exposed credentials, suspicious install hooks, typosquatted packages, and container misconfigs.',
  },
  {
    code: 'D7',
    name: 'Risk Intelligence',
    summary: 'Deduplicates correlated signals so overlapping findings are never double-counted in explainable scores.',
  },
  {
    code: 'D8',
    name: 'Defense & Response',
    summary: 'Coordinates incident triage, approval-gated baseline updates, audit history, and evidence-grounded reports.',
  },
];

export function LandingPage() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100">
      {/* Strict 3-Zone Top Bar */}
      <header className="border-b border-slate-800/80 bg-[#060B14]/90 backdrop-blur sticky top-0 z-40">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <Link to="/" className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0">
            QRYVEXA
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400">
            <a href="#architecture" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              DERIVERA
            </a>
            <a href="#capabilities" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Capabilities
            </a>
            <a href="#security-model" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Security Model
            </a>
            <Link to="/login" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Sign In
            </Link>
          </nav>

          <div className="shrink-0">
            <Link
              to={user ? '/dashboard' : '/register'}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 transition-colors whitespace-nowrap shrink-0"
            >
              <span>{user ? 'Open Console' : 'Create Account'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="max-w-7xl mx-auto px-6 pt-16 pb-20 lg:pt-24 lg:pb-24">
        <div className="grid lg:grid-cols-12 gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-center">
            <p className="text-xs font-medium text-teal-400 tracking-wide mb-4">
              DERIVERA Security Framework · Supply-Chain Defense
            </p>
            <h1 className="font-display text-[clamp(2.25rem,4vw,3.5rem)] font-bold tracking-tight text-white leading-[1.08] text-balance">
              Evidence-backed supply chain threat detection and defense
            </h1>
            <p className="mt-5 text-base text-slate-400 leading-relaxed max-w-xl">
              QRYVEXA analyzes uploaded archives and dependency manifests across eight deterministic and
              advisory engines—producing CycloneDX 1.5 SBOMs, real OSV.dev vulnerability correlations,
              SHA-256 integrity baselines, and explainable risk scores without executing untrusted code.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-4">
              <Link
                to={user ? '/dashboard' : '/login'}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 transition-colors whitespace-nowrap shrink-0"
              >
                <span>{user ? 'Launch Security Dashboard' : 'Launch Security Console'}</span>
                <ArrowRight className="w-4 h-4" aria-hidden="true" />
              </Link>
              <a
                href="#architecture"
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-slate-200 bg-[#0D1524] border border-slate-800 rounded-lg hover:border-slate-700 transition-colors whitespace-nowrap shrink-0"
              >
                Inspect 8 Engines
              </a>
            </div>
          </div>

          <div className="lg:col-span-6">
            <div className="h-full min-h-[300px] rounded-xl overflow-hidden border border-slate-800 bg-[#0D1524] relative">
              <img
                src="/src/assets/images/hero_supply_chain_architecture_1797508799482.jpg"
                alt="Isometric architectural lattice representing cryptographic software supply chain verification layers"
                referrerPolicy="no-referrer"
                className="w-full h-full object-cover"
              />
              <div className="absolute inset-0 bg-gradient-to-t from-[#060B14]/85 via-transparent to-transparent pointer-events-none" />
              <div className="absolute bottom-5 left-6 right-6 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
                <span>CycloneDX 1.5 SBOM · OSV.dev Advisory Correlation</span>
                <span className="font-mono text-teal-400">SHA-256 Baseline Guard</span>
              </div>
            </div>
          </div>
        </div>

        {/* Full-Width Key Architectural Proof Strip */}
        <div className="mt-14 grid grid-cols-2 lg:grid-cols-4 border border-slate-800/90 rounded-xl bg-[#0D1524] divide-y lg:divide-y-0 lg:divide-x divide-slate-800/90">
          <div className="p-5">
            <div className="font-mono text-2xl font-semibold text-white tabular-nums">8 Engines</div>
            <div className="mt-1 text-xs text-slate-400">D1 Component through D8 Defense</div>
          </div>
          <div className="p-5">
            <div className="font-mono text-2xl font-semibold text-white tabular-nums">CycloneDX 1.5</div>
            <div className="mt-1 text-xs text-slate-400">Exportable SBOM with PURLs</div>
          </div>
          <div className="p-5">
            <div className="font-mono text-2xl font-semibold text-white tabular-nums">Zero-Exec</div>
            <div className="mt-1 text-xs text-slate-400">Static archive bomb & traversal guard</div>
          </div>
          <div className="p-5">
            <div className="font-mono text-2xl font-semibold text-white tabular-nums">Approval-Gated</div>
            <div className="mt-1 text-xs text-slate-400">Explicit sign-off for response actions</div>
          </div>
        </div>
      </section>

      {/* DERIVERA 8-Engine Architecture */}
      <section id="architecture" className="border-t border-slate-800/80 bg-[#080E1A] py-20">
        <div className="max-w-7xl mx-auto px-6">
          <div className="max-w-2xl">
            <p className="text-xs font-medium text-teal-400 mb-2">DERIVERA Framework</p>
            <h2 className="font-display text-2xl sm:text-3xl font-bold text-white text-balance">
              Eight coordinated engines from manifest ingestion to incident defense
            </h2>
            <p className="mt-3 text-sm text-slate-400 leading-relaxed">
              Every finding is normalized into a canonical evidence schema and deduplicated before risk scoring,
              ensuring transparent arithmetic and full traceability back to original scanner outputs.
            </p>
          </div>

          <div className="mt-12 grid sm:grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-xl overflow-hidden">
            {ENGINES.map((engine) => (
              <div key={engine.code} className="bg-[#0D1524] p-6 flex flex-col justify-between">
                <div>
                  <div className="font-mono text-xs font-semibold text-teal-400">{engine.code}</div>
                  <h3 className="mt-2 font-display text-base font-semibold text-white">
                    {engine.name}
                  </h3>
                  <p className="mt-2 text-xs text-slate-400 leading-relaxed">{engine.summary}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Capabilities + Security Model */}
      <section id="capabilities" className="max-w-7xl mx-auto px-6 py-20">
        <div className="grid lg:grid-cols-12 gap-12 items-stretch">
          <div className="lg:col-span-5">
            <div className="h-full min-h-[280px] rounded-xl overflow-hidden border border-slate-800 bg-[#0D1524]">
              <img
                src="/src/assets/images/derivera_engine_core_1797508798310.jpg"
                alt="Anodized hardware security module representing cryptographic provenance and artifact integrity"
                referrerPolicy="no-referrer"
                className="w-full h-full object-cover"
              />
            </div>
          </div>

          <div id="security-model" className="lg:col-span-7 flex flex-col justify-center space-y-6">
            <div>
              <p className="text-xs font-medium text-cyan-400 mb-2">Engineering Safeguards</p>
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-white text-balance">
                Designed around honest limitations and untrusted-input isolation
              </h2>
            </div>

            <div className="grid sm:grid-cols-2 gap-6 pt-2">
              <div className="border-t border-slate-800 pt-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Lock className="w-4 h-4 text-teal-400" aria-hidden="true" />
                  <span>Archive & Path Confinement</span>
                </div>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  ZIP uploads enforce compression-ratio checks, entry limits, and strict path traversal rejection without executing uploaded scripts.
                </p>
              </div>
              <div className="border-t border-slate-800 pt-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <FileCode2 className="w-4 h-4 text-teal-400" aria-hidden="true" />
                  <span>No Double-Counting</span>
                </div>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  D7 groups overlapping signals across lockfiles and transitive chains into a single weighted risk factor per root cause.
                </p>
              </div>
              <div className="border-t border-slate-800 pt-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <GitFork className="w-4 h-4 text-teal-400" aria-hidden="true" />
                  <span>Grounded Explanations</span>
                </div>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  Reports bind every narrative conclusion and remediation step to verified scanner finding IDs, never fabricating zero-day claims.
                </p>
              </div>
              <div className="border-t border-slate-800 pt-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <ShieldCheck className="w-4 h-4 text-teal-400" aria-hidden="true" />
                  <span>Human-in-the-Loop Defense</span>
                </div>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  QRYVEXA never auto-deletes or mutates source files; incident resolution and baseline trust updates require explicit analyst approval.
                </p>
              </div>
            </div>

            <div className="pt-2 flex items-center gap-3 text-xs text-slate-400">
              <CheckCircle2 className="w-4 h-4 text-teal-400 shrink-0" aria-hidden="true" />
              <span>
                Includes a clearly labeled Sample Dataset Fixture to evaluate all 8 DERIVERA engines immediately after sign-in.
              </span>
            </div>
          </div>
        </div>
      </section>

      <footer className="border-t border-slate-800/80 py-8 px-6">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-teal-500" aria-hidden="true" />
            <span>QRYVEXA · DERIVERA Supply Chain Security Platform</span>
          </div>
          <div className="flex items-center gap-6">
            <Link to="/login" className="hover:text-slate-300 transition-colors">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-slate-300 transition-colors">
              Register
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
