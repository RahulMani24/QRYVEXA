import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

export function LoginPage() {
  const { login, bootstrapAdmin, bootstrapStatus, loading } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const isBootstrapMode = Boolean(bootstrapStatus?.needsAdminBootstrap);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (isBootstrapMode) {
        await bootstrapAdmin(name, email, password);
      } else {
        await login(email, password);
      }
      navigate('/dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100 flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto">
        <div className="mb-8">
          <Link to="/" className="inline-flex items-center gap-2 font-display text-xl font-bold text-white">
            <Shield className="w-5 h-5 text-teal-400" aria-hidden="true" />
            <span>QRYVEXA</span>
          </Link>
          <h1 className="mt-4 font-display text-2xl font-bold text-white">
            {isBootstrapMode ? 'Initialize Security Administrator' : 'Sign in to QRYVEXA'}
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            {isBootstrapMode
              ? 'First-run setup: create the initial administrator account to unlock the DERIVERA console.'
              : 'Access your supply-chain security projects, SBOMs, and DERIVERA risk analyses.'}
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          className="bg-[#0D1524] border border-slate-800 rounded-xl p-6 space-y-4"
        >
          {error && (
            <div className="p-3 rounded-lg bg-red-950/50 border border-red-800/60 text-xs text-red-200">
              {error}
            </div>
          )}

          {isBootstrapMode && (
            <div>
              <label htmlFor="admin-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                Administrator Name
              </label>
              <input
                id="admin-name"
                type="text"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Security Lead"
                className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
              />
            </div>
          )}

          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Work Email
            </label>
            <input
              id="login-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@organization.org"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 8 characters"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <button
            type="submit"
            disabled={submitting || loading}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 disabled:opacity-50 transition-colors"
          >
            <span>
              {submitting
                ? 'Authenticating...'
                : isBootstrapMode
                  ? 'Claim Admin & Enter Console'
                  : 'Sign In'}
            </span>
            <ArrowRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </form>

        {!isBootstrapMode && (
          <p className="mt-5 text-center text-xs text-slate-400">
            Need an analyst account?{' '}
            <Link to="/register" className="text-teal-400 hover:text-teal-300 font-medium">
              Create an account
            </Link>
          </p>
        )}
      </div>
    </div>
  );
}

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await register(name, email, password);
      navigate('/dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100 flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto">
        <div className="mb-8">
          <Link to="/" className="inline-flex items-center gap-2 font-display text-xl font-bold text-white">
            <Shield className="w-5 h-5 text-teal-400" aria-hidden="true" />
            <span>QRYVEXA</span>
          </Link>
          <h1 className="mt-4 font-display text-2xl font-bold text-white">Create QRYVEXA Account</h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Register to upload software artifacts, generate CycloneDX SBOMs, and run DERIVERA scans.
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          className="bg-[#0D1524] border border-slate-800 rounded-xl p-6 space-y-4"
        >
          {error && (
            <div className="p-3 rounded-lg bg-red-950/50 border border-red-800/60 text-xs text-red-200">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="reg-name" className="block text-xs font-medium text-slate-300 mb-1.5">
              Full Name
            </label>
            <input
              id="reg-name"
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Rahul Mani"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <div>
            <label htmlFor="reg-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Email Address
            </label>
            <input
              id="reg-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@university.edu"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <div>
            <label htmlFor="reg-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <input
              id="reg-password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 8 characters"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <div>
            <label htmlFor="reg-confirm" className="block text-xs font-medium text-slate-300 mb-1.5">
              Confirm Password
            </label>
            <input
              id="reg-confirm"
              type="password"
              required
              minLength={8}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Re-enter password"
              className="w-full px-3.5 py-2.5 text-sm bg-[#060B14] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-teal-400"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-950 bg-teal-400 rounded-lg hover:bg-teal-300 disabled:opacity-50 transition-colors"
          >
            <span>{submitting ? 'Creating Account...' : 'Register Account'}</span>
            <ArrowRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </form>

        <p className="mt-5 text-center text-xs text-slate-400">
          Already registered?{' '}
          <Link to="/login" className="text-teal-400 hover:text-teal-300 font-medium">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
