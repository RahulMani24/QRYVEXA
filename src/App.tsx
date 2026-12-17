import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext.tsx';
import { AuditLogsPage } from './pages/AuditLogsPage.tsx';
import { LoginPage, RegisterPage } from './pages/AuthPages.tsx';
import { DashboardPage } from './pages/DashboardPage.tsx';
import { DependencyGraphPage } from './pages/DependencyGraphPage.tsx';
import { DeriveraRiskPage } from './pages/DeriveraRiskPage.tsx';
import { IncidentsPage } from './pages/IncidentsPage.tsx';
import { IntegrityMonitoringPage } from './pages/IntegrityMonitoringPage.tsx';
import { LandingPage } from './pages/LandingPage.tsx';
import { ProjectOverviewPage } from './pages/ProjectOverviewPage.tsx';
import { ProjectsPage } from './pages/ProjectsPage.tsx';
import { ReportsPage } from './pages/ReportsPage.tsx';
import { SbomExplorerPage } from './pages/SbomExplorerPage.tsx';
import { ScanConfigPage } from './pages/ScanConfigPage.tsx';
import { ScanResultsPage } from './pages/ScanResultsPage.tsx';
import { SettingsPage } from './pages/SettingsPage.tsx';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage.tsx';
import { VulnerabilityExplorerPage } from './pages/VulnerabilityExplorerPage.tsx';

function ProtectedRoute({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#060B14] text-slate-400 flex items-center justify-center text-sm">
        Initializing QRYVEXA console...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/projects"
            element={
              <ProtectedRoute>
                <ProjectsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/projects/:projectId"
            element={
              <ProtectedRoute>
                <ProjectOverviewPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/scan-config"
            element={
              <ProtectedRoute>
                <ScanConfigPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans"
            element={
              <ProtectedRoute>
                <ScanResultsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans/:scanId"
            element={
              <ProtectedRoute>
                <ScanResultsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/vulnerabilities"
            element={
              <ProtectedRoute>
                <VulnerabilityExplorerPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/sbom"
            element={
              <ProtectedRoute>
                <SbomExplorerPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dependency-graph"
            element={
              <ProtectedRoute>
                <DependencyGraphPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/integrity"
            element={
              <ProtectedRoute>
                <IntegrityMonitoringPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/threats"
            element={
              <ProtectedRoute>
                <ThreatIntelligencePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/derivera"
            element={
              <ProtectedRoute>
                <DeriveraRiskPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/incidents"
            element={
              <ProtectedRoute>
                <IncidentsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/reports"
            element={
              <ProtectedRoute>
                <ReportsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/audit-logs"
            element={
              <ProtectedRoute>
                <AuditLogsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <SettingsPage />
              </ProtectedRoute>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
