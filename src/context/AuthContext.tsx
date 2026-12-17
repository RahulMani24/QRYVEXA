import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiFetch, type BootstrapStatus, setMemoryToken, type User } from '../lib/api.ts';

interface AuthContextValue {
  user: User | null;
  token: string | null;
  bootstrapStatus: BootstrapStatus | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  bootstrapAdmin: (name: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshBootstrapStatus: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [bootstrapStatus, setBootstrapStatus] = useState<BootstrapStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshBootstrapStatus = useCallback(async () => {
    try {
      const status = await apiFetch<BootstrapStatus>('/api/auth/bootstrap-status');
      setBootstrapStatus(status);
    } catch {
      setBootstrapStatus({ needsAdminBootstrap: false, envPasscodeConfigured: false, totalUsers: 1 });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshBootstrapStatus();
  }, [refreshBootstrapStatus]);

  const applyAuth = useCallback((nextToken: string, nextUser: User) => {
    setMemoryToken(nextToken);
    setToken(nextToken);
    setUser(nextUser);
    setBootstrapStatus((prev) =>
      prev ? { ...prev, needsAdminBootstrap: false, totalUsers: Math.max(1, prev.totalUsers) } : prev
    );
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      const res = await apiFetch<{ token: string; user: User }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      applyAuth(res.token, res.user);
    },
    [applyAuth]
  );

  const register = useCallback(
    async (name: string, email: string, password: string) => {
      const res = await apiFetch<{ token: string; user: User }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ name, email, password }),
      });
      applyAuth(res.token, res.user);
    },
    [applyAuth]
  );

  const bootstrapAdmin = useCallback(
    async (name: string, email: string, password: string) => {
      const res = await apiFetch<{ token: string; user: User }>('/api/auth/bootstrap-admin', {
        method: 'POST',
        body: JSON.stringify({ name, email, password }),
      });
      applyAuth(res.token, res.user);
    },
    [applyAuth]
  );

  const logout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless
    }
    setMemoryToken(null);
    setToken(null);
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        bootstrapStatus,
        loading,
        login,
        register,
        bootstrapAdmin,
        logout,
        refreshBootstrapStatus,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
