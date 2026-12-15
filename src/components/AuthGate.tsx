import React, { useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Database,
  Lock,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { XiphosLogo } from './XiphosLogo';
import { GoogleSignInButton } from './GoogleSignInButton';
import { FortressDefenseCanvas } from './FortressDefenseCanvas';
import { signInWithGoogle } from '../lib/firebase';
import { mapFirebaseAuthError } from '../lib/authHelpers';
import type { UserRole } from '../types/xiphos';

interface AuthGateProps {
  onEnterDemo: (role: UserRole) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ onEnterDemo }) => {
  const [demoRole, setDemoRole] = useState<UserRole>('Administrator');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleGoogle = async () => {
    if (busy) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await signInWithGoogle();
      setNotice('Authenticated with Google. Loading your XIPHOS SOC workspace...');
    } catch (err) {
      const code = (err as { code?: string })?.code ?? '';
      const hostname = typeof window !== 'undefined' ? window.location.hostname : '';
      const msg = mapFirebaseAuthError(err, hostname);
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setNotice(msg);
      } else {
        setError(msg);
      }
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
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-[#E6DDBE]">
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

        {/* Right Operator Authentication Panel */}
        <div className="lg:col-span-5 p-6 sm:p-7 rounded-xl xiphos-surface flex flex-col justify-between space-y-5">
          <div className="space-y-5">
            <div>
              <p className="text-[11px] font-mono font-semibold uppercase tracking-wider text-[#785300]">
                Citadel Access Gate
              </p>
              <h2 className="font-display text-xl font-bold text-[#1B1711] mt-1">
                Operator Sign In
              </h2>
              <p className="text-xs text-[#5C5344] mt-1 leading-relaxed">
                Sign in with your Google Workspace or personal Google account for cloud-synced SOC
                records and Role-Based Access Control.
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2"
              >
                <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="p-3 rounded-lg bg-[#F7EED2] border border-[#D4B45A] text-xs text-[#5C4100] flex items-start gap-2"
              >
                <CheckCircle2 className="w-4 h-4 text-[#8C6200] shrink-0 mt-0.5" />
                <span>{notice}</span>
              </div>
            )}

            <div className="space-y-3">
              <GoogleSignInButton
                onClick={handleGoogle}
                disabled={busy}
                loading={busy}
                label="Sign in with Google"
                className="w-full py-3"
              />
              <p className="text-[11px] text-[#6B604C] text-center">
                Uses standard Google identity only. Gmail inbox scanning permissions are requested
                separately inside the Gmail Security module.
              </p>
            </div>

            {/* Verified Operator Session Guarantees */}
            <div className="rounded-lg bg-[#FAF8F1] border border-[#E6DDBE] p-3.5 space-y-2.5 text-xs">
              <div className="flex items-start gap-2.5">
                <Database className="w-4 h-4 text-[#8C6200] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">Persistent Firestore Workspace</p>
                  <p className="text-[11px] text-[#5C5344]">
                    Threats, incidents, assets, settings, and immutable audit logs sync across
                    sessions.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-2.5">
                <Users className="w-4 h-4 text-[#8C6200] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">Enforced Operator RBAC</p>
                  <p className="text-[11px] text-[#5C5344]">
                    Verified identity scoping with Administrator, Security Analyst, and Viewer
                    controls.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-[#8C6200] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">Zero Default Mock Data</p>
                  <p className="text-[11px] text-[#5C5344]">
                    Every workspace starts clean and populates exclusively from your scans and
                    telemetry.
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Instant Clean Local Workspace Fallback / Sandbox */}
          <div className="pt-4 border-t border-[#E6DDBE] space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-xs font-semibold text-[#1B1711]">Instant Clean Workspace</p>
                <p className="text-[11px] text-[#5C5344]">
                  Run live scans &amp; playbooks locally without Google sign-in.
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
              disabled={busy}
              onClick={() => onEnterDemo(demoRole)}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-sm font-semibold hover:bg-[#704E00] transition-colors disabled:opacity-60 cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" />
              Enter Clean SOC Workspace ({demoRole})
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </motion.div>
    </div>
  );
};
