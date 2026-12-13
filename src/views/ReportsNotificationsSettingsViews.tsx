import React, { useEffect, useState } from 'react';
import { AlertCircle, Bell, CheckCircle2, Download, FileText, ShieldCheck, Sliders, Users } from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import {
  exportSecurityReport,
  type ReportFormat,
  type ReportType,
} from '../lib/reportGenerator';
import { ExecutiveSummaryReportCard } from '../components/ExecutiveSummaryReportCard';
import { WebhookSettingsPanel } from '../components/WebhookSettingsPanel';
import type { UserRole } from '../types/xiphos';

const REPORT_TYPES: ReportType[] = [
  'Security Assessment Report',
  'Threat Detection Report',
  'Malware Analysis Report',
  'Phishing Analysis Report',
  'Vulnerability Assessment Report',
  'Network Traffic Analysis Report',
  'Incident Response Report',
  'Daily Security Summary',
];

const REPORT_FORMATS: ReportFormat[] = ['PDF', 'DOCX', 'CSV', 'JSON'];

// ==================== REPORT GENERATOR MODULE ====================
export const ReportsView: React.FC = () => {
  const {
    user,
    settings,
    healthScore,
    threats,
    incidents,
    vulnerabilities,
    assets,
    malwareReports,
    phishingReports,
    networkFlows,
    recordAudit,
  } = useXiphos();

  const [reportType, setReportType] = useState<ReportType>('Security Assessment Report');
  const [format, setFormat] = useState<ReportFormat>('PDF');
  const [busy, setBusy] = useState(false);
  const [lastExport, setLastExport] = useState<string | null>(null);

  const handleGenerate = async () => {
    setBusy(true);
    try {
      const filename = await exportSecurityReport(
        {
          reportType,
          organizationName: settings.organizationName,
          generatedBy: user?.email ?? 'operator@xiphos.local',
          healthScore,
          threats,
          incidents,
          vulnerabilities,
          assets,
          malwareReports,
          phishingReports,
          networkFlows,
        },
        format
      );
      setLastExport(filename);
      await recordAudit('REPORT_EXPORTED', filename, 'Success', `Generated ${format} ${reportType}.`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-[#1B1711]">Automated Security Report Generator</h1>
        <p className="text-sm text-[#5C5344] mt-0.5">
          Export board-ready executive summary PDFs on demand or on an automated schedule, plus custom multi-format SOC reports
        </p>
      </div>

      <ExecutiveSummaryReportCard />

      <div className="space-y-3">
        <div>
          <h2 className="font-display text-base font-bold text-[#1B1711]">Custom Multi-Format SOC Reports</h2>
          <p className="text-xs text-[#5C5344] mt-0.5">
            Package specialized templates across PDF, DOCX, CSV, and JSON formats
          </p>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 xiphos-surface rounded-xl p-6 space-y-5">
            <div>
              <label htmlFor="rep-type" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                Report Template
              </label>
              <select
                id="rep-type"
                value={reportType}
                onChange={(e) => setReportType(e.target.value as ReportType)}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2.5 text-sm text-[#1B1711]"
              >
                {REPORT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <p className="text-xs font-medium text-[#3F382E] mb-2">Export File Format</p>
              <div className="grid grid-cols-4 gap-2">
                {REPORT_FORMATS.map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => setFormat(fmt)}
                    className={`py-2 rounded-lg text-xs font-mono font-semibold border transition-colors cursor-pointer ${
                      format === fmt
                        ? 'bg-[#EFE3BE] border-[#996E00] text-[#634300]'
                        : 'bg-[#FAF8F1] border-[#DDD2B6] text-[#5C5344] hover:text-[#1B1711]'
                    }`}
                  >
                    {fmt}
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              disabled={busy}
              onClick={handleGenerate}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer"
            >
              <Download className="w-4 h-4" />
              {busy ? 'Generating Report...' : `Download ${format} Report`}
            </button>

            {lastExport && (
              <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0" />
                <span>Exported valid file: <strong className="font-mono">{lastExport}</strong></span>
              </div>
            )}
          </div>

          {/* Report Content Preview */}
          <div className="lg:col-span-7 xiphos-surface rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[#E6DDBE] pb-3">
              <div>
                <p className="font-mono text-[11px] font-semibold text-[#785300]">XIPHOS — INTELLIGENCE AGAINST DIGITAL THREATS</p>
                <h2 className="font-display text-lg font-bold text-[#1B1711] mt-0.5">{reportType}</h2>
              </div>
              <FileText className="w-5 h-5 text-[#8C6200]" />
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
              <div>
                <span className="text-[#6B604C]">Health Score</span>
                <p className="font-mono text-lg font-semibold text-[#15803D] mt-0.5">
                  {healthScore.score}/100 ({healthScore.grade})
                </p>
              </div>
              <div>
                <span className="text-[#6B604C]">Threats Included</span>
                <p className="font-mono text-lg font-semibold text-[#1B1711] mt-0.5">{threats.length}</p>
              </div>
              <div>
                <span className="text-[#6B604C]">Incidents Included</span>
                <p className="font-mono text-lg font-semibold text-[#1B1711] mt-0.5">{incidents.length}</p>
              </div>
              <div>
                <span className="text-[#6B604C]">CVEs / Assets</span>
                <p className="font-mono text-lg font-semibold text-[#1B1711] mt-0.5">
                  {vulnerabilities.length} / {assets.length}
                </p>
              </div>
            </div>

            <div className="space-y-2 text-xs text-[#3F382E] pt-2 border-t border-[#E6DDBE]">
              <p className="font-semibold text-[#1B1711]">Sections Packaged in Export:</p>
              <ul className="list-disc pl-4 space-y-1 text-[#5C5344]">
                <li>XIPHOS organization header, analyst attribution, and ISO-8601 generation timestamp</li>
                <li>Executive risk summary and Security Health Score factor breakdown</li>
                <li>Threat classification metrics, malware/phishing findings, and network flow counts</li>
                <li>Supporting evidence table distinguishing LIVE, ANALYZED, and DEMO telemetry</li>
                <li>Prioritized defensive remediation guidance</li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

// ==================== NOTIFICATIONS MODULE ====================
export const NotificationsView: React.FC = () => {
  const { notifications, markNotificationRead, markAllNotificationsRead, integrations } = useXiphos();
  const [onlyUnread, setOnlyUnread] = useState(false);

  const smtp = integrations.find((i) => i.id === 'smtp');
  const displayed = notifications.filter((n) => !onlyUnread || !n.read);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Alert &amp; Notification Center</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Severity-prioritized alerts delivered in real time via WebSocket · Email delivery:{' '}
            <span className="font-mono text-[#1B1711] font-medium">{smtp?.configured ? 'SMTP LIVE' : 'SMTP UNCONFIGURED'}</span>
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-[#3F382E] cursor-pointer">
            <input
              type="checkbox"
              checked={onlyUnread}
              onChange={(e) => setOnlyUnread(e.target.checked)}
              className="accent-[#8C6200]"
            />
            Unread only
          </label>
          <button
            type="button"
            onClick={markAllNotificationsRead}
            className="px-3.5 py-2 rounded-lg bg-white border border-[#D8CBA8] text-xs font-semibold text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer"
          >
            Mark All Read
          </button>
        </div>
      </div>

      <div className="space-y-3">
        {displayed.map((n) => (
          <div
            key={n.id}
            className={`xiphos-surface rounded-xl p-4 flex flex-wrap items-start justify-between gap-4 ${
              !n.read ? 'border-[#B8860B] bg-[#FAF8F1]' : ''
            }`}
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs">
                <span
                  className={
                    n.severity === 'Critical'
                      ? 'text-[#B91C1C] font-semibold'
                      : n.severity === 'High'
                        ? 'text-[#C26B00] font-semibold'
                        : 'text-[#785300] font-semibold'
                  }
                >
                  {n.severity}
                </span>
                <span className="text-[#C7BA9C]">·</span>
                <span className="text-[#5C5344]">{n.category}</span>
                <span className="text-[#C7BA9C]">·</span>
                <span className="font-mono text-[11px] text-[#6B604C]">
                  {new Date(n.createdAt).toLocaleString()}
                </span>
              </div>
              <p className="text-sm font-bold text-[#1B1711]">{n.title}</p>
              <p className="text-xs text-[#3F382E]">{n.message}</p>
            </div>
            {!n.read && (
              <button
                type="button"
                onClick={() => markNotificationRead(n.id)}
                className="text-xs font-semibold text-[#785300] hover:underline cursor-pointer shrink-0"
              >
                Mark read
              </button>
            )}
          </div>
        ))}
        {displayed.length === 0 && (
          <div className="xiphos-surface rounded-xl p-10 text-center space-y-2">
            <Bell className="w-7 h-7 text-[#8C6200] mx-auto" />
            <p className="text-sm font-semibold text-[#1B1711]">No active notifications</p>
            <p className="text-xs text-[#5C5344]">Critical and high-severity detections will appear here in real time.</p>
          </div>
        )}
      </div>
    </div>
  );
};

// ==================== SETTINGS, RBAC & AUDIT LOGS ====================
export const SettingsView: React.FC = () => {
  const {
    user,
    settings,
    saveSettings,
    integrations,
    managedUsers,
    updateManagedUserRole,
    auditLogs,
  } = useXiphos();

  const [orgName, setOrgName] = useState(settings.organizationName);
  const [threshold, setThreshold] = useState(settings.anomalyThreshold);
  const [retention, setRetention] = useState(settings.retentionDays);
  const [emailAlerts, setEmailAlerts] = useState(settings.emailAlertsEnabled);
  const [alertEmail, setAlertEmail] = useState(settings.alertEmail);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [saveErr, setSaveErr] = useState<string | null>(null);

  useEffect(() => {
    setOrgName(settings.organizationName);
    setThreshold(settings.anomalyThreshold);
    setRetention(settings.retentionDays);
    setEmailAlerts(settings.emailAlertsEnabled);
    setAlertEmail(settings.alertEmail);
  }, [
    settings.organizationName,
    settings.anomalyThreshold,
    settings.retentionDays,
    settings.emailAlertsEnabled,
    settings.alertEmail,
  ]);

  const isAdmin = user?.role === 'Administrator';

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveErr(null);
    setSavedMsg(null);
    try {
      await saveSettings({
        organizationName: orgName.trim() || 'XIPHOS Security Operations',
        anomalyThreshold: threshold,
        retentionDays: retention,
        emailAlertsEnabled: emailAlerts,
        alertEmail: alertEmail.trim(),
      });
      setSavedMsg('Platform settings saved and recorded in audit log.');
      setTimeout(() => setSavedMsg(null), 3500);
    } catch (err) {
      setSaveErr(err instanceof Error ? err.message : 'Unable to save platform settings.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-[#1B1711]">Platform Settings, RBAC &amp; Audit Logs</h1>
        <p className="text-sm text-[#5C5344] mt-0.5">
          Configure detection parameters, retention, operator roles, and inspect immutable security audit records
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* General & Detection Settings */}
        <form onSubmit={handleSave} className="xl:col-span-6 xiphos-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-[#1B1711] font-display font-bold text-sm">
            <Sliders className="w-4 h-4 text-[#8C6200]" />
            Organization &amp; Detection Configuration
          </div>

          <div>
            <label htmlFor="set-org" className="block text-xs font-medium text-[#3F382E] mb-1">
              Organization Name
            </label>
            <input
              id="set-org"
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711] focus:outline-none focus:border-[#996E00]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="set-thresh" className="flex justify-between text-xs font-medium text-[#3F382E] mb-1">
                <span>Default Anomaly Threshold</span>
                <span className="font-mono font-semibold text-[#785300]">{threshold.toFixed(2)}</span>
              </label>
              <input
                id="set-thresh"
                type="range"
                min="0.2"
                max="0.85"
                step="0.01"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className="w-full accent-[#8C6200]"
              />
            </div>

            <div>
              <label htmlFor="set-ret" className="block text-xs font-medium text-[#3F382E] mb-1">
                Log Data Retention (Days)
              </label>
              <select
                id="set-ret"
                value={retention}
                onChange={(e) => setRetention(Number(e.target.value))}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711]"
              >
                <option value={30}>30 Days</option>
                <option value={90}>90 Days</option>
                <option value={180}>180 Days</option>
                <option value={365}>365 Days</option>
              </select>
            </div>
          </div>

          <div className="space-y-2 pt-2 border-t border-[#E6DDBE]">
            <label className="inline-flex items-center gap-2 text-xs text-[#3F382E] cursor-pointer">
              <input
                type="checkbox"
                checked={emailAlerts}
                onChange={(e) => setEmailAlerts(e.target.checked)}
                className="accent-[#8C6200]"
              />
              Enable Critical Alert Email Forwarding (requires server SMTP env)
            </label>
            <input
              type="email"
              value={alertEmail}
              onChange={(e) => setAlertEmail(e.target.value)}
              placeholder="soc-alerts@organization.com"
              aria-label="Alert destination email"
              className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
          </div>

          {saveErr && (
            <div role="alert" className="p-2.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0" />
              {saveErr}
            </div>
          )}

          {savedMsg && (
            <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
              {savedMsg}
            </div>
          )}

          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer"
          >
            Save Configuration
          </button>
        </form>

        {/* RBAC User Management */}
        <div className="xl:col-span-6 xiphos-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-[#1B1711] font-display font-bold text-sm">
              <Users className="w-4 h-4 text-[#8C6200]" />
              Role-Based Access Control (RBAC)
            </div>
            <span className="font-mono text-xs font-semibold text-[#785300]">Your Role: {user?.role}</span>
          </div>

          <p className="text-xs text-[#5C5344]">
            Only Administrators can modify user permissions or trigger containment playbooks. API secrets are managed exclusively in server environment variables.
          </p>

          <div className="space-y-2.5">
            {managedUsers.length === 0 ? (
              <p className="text-xs text-[#6B604C] py-3">No active operator profiles loaded.</p>
            ) : (
              managedUsers.map((u) => (
                <div
                  key={u.uid}
                  className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] flex flex-wrap items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <p className="font-semibold text-[#1B1711]">{u.displayName}</p>
                    <p className="font-mono text-[11px] text-[#5C5344]">{u.email}</p>
                  </div>
                  <select
                    aria-label={`Role for ${u.email}`}
                    disabled={!isAdmin}
                    value={u.role}
                    onChange={(e) => updateManagedUserRole(u.uid, e.target.value as UserRole)}
                    className="bg-white border border-[#D8CBA8] rounded-lg px-2.5 py-1.5 text-xs text-[#1B1711] disabled:opacity-50"
                  >
                    <option value="Administrator">Administrator</option>
                    <option value="Security Analyst">Security Analyst</option>
                    <option value="Viewer">Viewer</option>
                  </select>
                </div>
              ))
            )}
          </div>

          <div className="pt-3 border-t border-[#E6DDBE] space-y-2">
            <p className="text-xs font-semibold text-[#1B1711] flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-[#15803D]" />
              Backend Integrations Summary
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              {integrations.map((intg) => (
                <div key={intg.id} className="flex items-center justify-between p-2 rounded bg-[#FAF8F1] border border-[#DDD2B6]">
                  <span className="text-[#3F382E] truncate pr-2">{intg.name.split('(')[0].trim()}</span>
                  <span className={`font-mono text-[11px] font-semibold shrink-0 ${intg.configured ? 'text-[#15803D]' : 'text-[#6B604C]'}`}>
                    {intg.mode === 'PUBLIC_API' ? 'LIVE' : intg.mode}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Real-Time Alert Webhooks */}
      <WebhookSettingsPanel />

      {/* Audit Logs */}
      <div className="xiphos-surface rounded-xl p-5 space-y-3">
        <h2 className="font-display text-base font-bold text-[#1B1711]">Security Audit Trail ({auditLogs.length})</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#E6DDBE] text-[11px] font-semibold text-[#5C5344]">
                <th className="py-2.5 pr-3">Timestamp</th>
                <th className="py-2.5 pr-3">Operator</th>
                <th className="py-2.5 pr-3">Action</th>
                <th className="py-2.5 pr-3">Target</th>
                <th className="py-2.5 pr-3">Outcome</th>
                <th className="py-2.5">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F2ECDB]">
              {auditLogs.map((log) => (
                <tr key={log.id} className="hover:bg-[#FAF8F1]">
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-[#5C5344] whitespace-nowrap">
                    {new Date(log.createdAt).toLocaleString()}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[#3F382E] whitespace-nowrap">{log.actorEmail}</td>
                  <td className="py-2.5 pr-3 font-mono font-semibold text-[#785300] whitespace-nowrap">{log.action}</td>
                  <td className="py-2.5 pr-3 text-[#1B1711] whitespace-nowrap">{log.target}</td>
                  <td className="py-2.5 pr-3 font-semibold whitespace-nowrap">
                    <span
                      className={
                        log.outcome === 'Success'
                          ? 'text-[#15803D]'
                          : log.outcome === 'Denied'
                            ? 'text-[#B91C1C]'
                            : 'text-[#C26B00]'
                      }
                    >
                      {log.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 text-[#5C5344]">{log.details}</td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#6B604C]">
                    No audit events recorded in this workspace yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
