import { useMemo, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  FileCode2,
  FileText,
  FolderKanban,
  GitFork,
  History,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  ScanSearch,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

interface NavGroup {
  label: string;
  items: Array<{ to: string; label: string; tag?: string; icon: typeof LayoutDashboard }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Workspace',
    items: [
      { to: '/dashboard', label: 'Security Overview', icon: LayoutDashboard },
      { to: '/projects', label: 'Projects & Uploads', icon: FolderKanban },
      { to: '/scan-config', label: 'Scan Configuration', icon: SlidersHorizontal },
      { to: '/scans', label: 'Scan History', icon: ScanSearch },
    ],
  },
  {
    label: 'DERIVERA Engines',
    items: [
      { to: '/sbom', label: 'SBOM Inventory', tag: 'D2', icon: FileCode2 },
      { to: '/vulnerabilities', label: 'Vulnerabilities', tag: 'D3', icon: Shield },
      { to: '/integrity', label: 'Integrity & Cosign', tag: 'D4', icon: Lock },
      { to: '/dependency-graph', label: 'Dependency Graph', tag: 'D5', icon: GitFork },
      { to: '/threats', label: 'Threat Detection', tag: 'D6', icon: AlertTriangle },
      { to: '/derivera', label: 'Risk Intelligence', tag: 'D7', icon: Activity },
    ],
  },
  {
    label: 'Defense & Audit',
    items: [
      { to: '/incidents', label: 'Incident Triage', tag: 'D8', icon: ShieldCheck },
      { to: '/reports', label: 'Security Reports', icon: FileText },
      { to: '/audit-logs', label: 'Audit Trail', icon: History },
      { to: '/settings', label: 'System Settings', icon: Settings },
    ],
  },
];

export function ConsoleLayout({
  title,
  breadcrumb,
  actions,
  children,
}: {
  title: string;
  breadcrumb?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [navQuery, setNavQuery] = useState('');

  const filteredGroups = useMemo(() => {
    const q = navQuery.trim().toLowerCase();
    if (!q) return NAV_GROUPS;
    return NAV_GROUPS.map((g) => ({
      ...g,
      items: g.items.filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          (item.tag && item.tag.toLowerCase().includes(q))
      ),
    })).filter((g) => g.items.length > 0);
  }, [navQuery]);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const initials = (user?.name || 'QA')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#080D18] border-r border-slate-800/80">
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800/80">
        <Link
          to="/dashboard"
          className="font-display text-[17px] font-bold tracking-tight text-white whitespace-nowrap shrink-0"
        >
          QRYVEXA
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100"
          aria-label="Close navigation menu"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Quick Module Filter */}
      <div className="px-3.5 pt-4 pb-2">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="text"
            value={navQuery}
            onChange={(e) => setNavQuery(e.target.value)}
            placeholder="Jump to module..."
            aria-label="Filter navigation modules"
            className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-[#0D1524] border border-slate-800 rounded-md text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-teal-500/60"
          />
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-5" aria-label="Console navigation">
        {filteredGroups.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-1.5 text-[11px] font-medium text-slate-500">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active =
                  location.pathname === item.to ||
                  (item.to !== '/dashboard' && location.pathname.startsWith(`${item.to}/`));
                const Icon = item.icon;
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-[#111D30] text-white border border-slate-700/80'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/35 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${active ? 'text-teal-400' : 'text-slate-500'}`}
                        aria-hidden="true"
                      />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.tag && (
                      <span className={`font-mono text-[10px] ${active ? 'text-teal-400' : 'text-slate-600'}`}>
                        {item.tag}
                      </span>
                    )}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-slate-800/80 bg-[#070B15]">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-[#111D30] border border-slate-700 flex items-center justify-center font-mono text-xs font-semibold text-teal-400 shrink-0">
            {initials}
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-200 truncate">{user?.name}</div>
            <div className="text-[11px] text-slate-500 truncate">{user?.role} · {user?.email}</div>
          </div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="mt-3 w-full flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-300 bg-[#0D1524] border border-slate-800 rounded-lg hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0"
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100 flex">
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full">{sidebarContent}</div>
          <div
            className="flex-1 bg-black/70"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-4 sm:px-8 border-b border-slate-800/80 bg-[#060B14]/95 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-300 hover:text-white"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              {breadcrumb && (
                <div className="text-[11px] text-slate-500 truncate">{breadcrumb}</div>
              )}
              <h1 className="font-display text-base sm:text-lg font-semibold text-white truncate">
                {title}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">{actions}</div>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
