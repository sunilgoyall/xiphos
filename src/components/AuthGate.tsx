import React, { useState } from 'react';
import { motion } from 'motion/react';
import { Lock, Mail, User, ArrowRight, ShieldCheck, KeyRound, AlertCircle, CheckCircle2 } from 'lucide-react';
import { XiphosLogo } from './XiphosLogo';
import { GoogleSignInButton } from './GoogleSignInButton';
import { FortressDefenseCanvas } from './FortressDefenseCanvas';
import {
  recoverPassword,
  registerWithEmail,
  signInWithEmail,
  signInWithGoogle,
} from '../lib/firebase';
import type { UserRole } from '../types/xiphos';

interface AuthGateProps {
  onEnterDemo: (role: UserRole) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ onEnterDemo }) => {
  const [mode, setMode] = useState<'login' | 'register' | 'recover'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [demoRole, setDemoRole] = useState<UserRole>('Administrator');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const mapAuthError = (err: unknown): string => {
    const code = (err as { code?: string })?.code ?? '';
    if (code === 'auth/operation-not-allowed') {
      return 'Email/Password sign-in is not yet enabled in Firebase Console. Use Sign in with Google or launch an Instant Workspace Session below.';
    }
    if (code === 'auth/popup-closed-by-user') {
      return 'Google sign-in popup was closed before completion.';
    }
    if (code === 'auth/invalid-credential' || code === 'auth/wrong-password' || code === 'auth/user-not-found') {
      return 'Invalid email or password. Check credentials or use password recovery.';
    }
    if (code === 'auth/weak-password') {
      return 'Password must be at least 6 characters long.';
    }
    return err instanceof Error ? err.message : 'Authentication failed. Please try again.';
  };

  const handleGoogle = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(mapAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!email.trim() || !email.includes('@')) {
      setError('Enter a valid operator email address.');
      return;
    }

    setBusy(true);
    try {
      if (mode === 'recover') {
        await recoverPassword(email.trim());
        setNotice('Password recovery link dispatched if an account exists for this email.');
      } else if (mode === 'register') {
        if (password.length < 6) {
          setError('Password must be at least 6 characters.');
          setBusy(false);
          return;
        }
        await registerWithEmail(email.trim(), password, displayName || email.split('@')[0]);
      } else {
        if (!password) {
          setError('Enter your password.');
          setBusy(false);
          return;
        }
        await signInWithEmail(email.trim(), password);
      }
    } catch (err) {
      setError(mapAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F3EFE4] xiphos-grid-bg text-[#1B1711] flex items-center justify-center p-4 sm:p-6">
      <motion.div
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
        className="w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch"
      >
        {/* Left Enterprise Citadel Briefing Column */}
        <div className="lg:col-span-7 flex flex-col justify-between p-5 sm:p-6 rounded-xl xiphos-surface space-y-4">
          <div className="space-y-3">
            <XiphosLogo size="md" showWordmark showTagline />
            <div className="space-y-1.5">
              <h1 className="font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[#1B1711] leading-tight">
                AI-Powered Threat Detection &amp; Autonomous Defense Center
              </h1>
              <p className="text-xs sm:text-sm text-[#5C5344] leading-relaxed max-w-prose">
                Guard endpoints, mail, and cloud perimeters with real-time behavioral ML models,
                automated host-quarantine playbooks, passive malware inspection, and live NVD/CISA
                KEV threat intelligence.
              </p>
            </div>

            {/* Live Citadel Motion Graphics Preview */}
            <FortressDefenseCanvas
              threats={[]}
              activePlaybooks={0}
              quarantinedHosts={0}
              healthScore={100}
              compact
            />

            <div className="grid grid-cols-2 gap-4 pt-2 border-t border-[#E6DDBE]">
              <div>
                <p className="text-[11px] font-mono font-semibold text-[#785300]">DETECTION ENGINE</p>
                <p className="text-xs font-medium text-[#1B1711] mt-0.5">
                  Isolation Forest · Random Forest · K-Means
                </p>
              </div>
              <div>
                <p className="text-[11px] font-mono font-semibold text-[#785300]">AUTOMATED DEFENSE</p>
                <p className="text-xs font-medium text-[#1B1711] mt-0.5">
                  SOC Quarantine Playbooks · Slack Webhooks
                </p>
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-[#E6DDBE] space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-sm font-semibold text-[#1B1711]">Instant Clean Workspace</p>
                <p className="text-xs text-[#5C5344]">
                  Launch an empty zero-seed SOC workspace to run live scans, playbooks, and analysis.
                </p>
              </div>
              <label className="sr-only" htmlFor="demo-role-select">
                Session Role
              </label>
              <select
                id="demo-role-select"
                value={demoRole}
                onChange={(e) => setDemoRole(e.target.value as UserRole)}
                className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-1.5 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00]"
              >
                <option value="Administrator">Administrator</option>
                <option value="Security Analyst">Security Analyst</option>
                <option value="Viewer">Viewer</option>
              </select>
            </div>
            <button
              type="button"
              onClick={() => onEnterDemo(demoRole)}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#EFE3BE] border border-[#B8860B] text-[#634300] text-sm font-semibold hover:bg-[#E6D298] transition-colors cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4 text-[#8C6200]" />
              Enter Clean SOC Workspace ({demoRole})
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Right Auth Panel */}
        <div className="lg:col-span-5 p-6 sm:p-8 rounded-xl xiphos-surface flex flex-col justify-center">
          <div className="flex items-center justify-between gap-4 mb-6">
            <div>
              <h2 className="font-display text-xl font-bold text-[#1B1711]">
                {mode === 'login'
                  ? 'Operator Sign In'
                  : mode === 'register'
                    ? 'Create Operator Account'
                    : 'Recover Account Access'}
              </h2>
              <p className="text-xs text-[#5C5344] mt-1">
                Secured with Firebase Authentication &amp; Role-Based Access Control
              </p>
            </div>
          </div>

          <GoogleSignInButton
            onClick={handleGoogle}
            disabled={busy}
            loading={busy}
            label="Sign in with Google"
            className="w-full"
          />

          <div className="flex items-center gap-3 my-5">
            <div className="h-px flex-1 bg-[#E6DDBE]" />
            <span className="text-xs text-[#7D7159]">or email credentials</span>
            <div className="h-px flex-1 bg-[#E6DDBE]" />
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {notice && (
            <div className="mb-4 p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0 mt-0.5" />
              <span>{notice}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label htmlFor="auth-name" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                  Full Name
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-[#7D7159] absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-name"
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="w-full pl-9 pr-3 py-2.5 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-sm text-[#1B1711] placeholder:text-[#7D7159] focus:outline-none focus:border-[#996E00]"
                  />
                </div>
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                Work Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-[#7D7159] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.com"
                  className="w-full pl-9 pr-3 py-2.5 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-sm text-[#1B1711] placeholder:text-[#7D7159] focus:outline-none focus:border-[#996E00]"
                />
              </div>
            </div>

            {mode !== 'recover' && (
              <div>
                <label htmlFor="auth-password" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#7D7159] absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-password"
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full pl-9 pr-3 py-2.5 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-sm text-[#1B1711] placeholder:text-[#7D7159] focus:outline-none focus:border-[#996E00]"
                  />
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] font-semibold text-sm hover:bg-[#704E00] transition-colors disabled:opacity-60 cursor-pointer"
            >
              {mode === 'recover' ? <KeyRound className="w-4 h-4" /> : null}
              {busy
                ? 'Authenticating...'
                : mode === 'login'
                  ? 'Sign In to XIPHOS'
                  : mode === 'register'
                    ? 'Register Account'
                    : 'Send Recovery Email'}
            </button>
          </form>

          <div className="mt-5 flex items-center justify-between text-xs text-[#5C5344]">
            {mode === 'login' ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setError(null);
                  }}
                  className="hover:text-[#785300] font-medium transition-colors cursor-pointer"
                >
                  Create account
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('recover');
                    setError(null);
                  }}
                  className="hover:text-[#785300] font-medium transition-colors cursor-pointer"
                >
                  Forgot password?
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className="hover:text-[#785300] font-medium transition-colors cursor-pointer"
              >
                Back to Sign In
              </button>
            )}
          </div>
        </div>
      </motion.div>
    </div>
  );
};
