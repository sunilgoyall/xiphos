import React, { useMemo } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { FortressDefenseCanvas } from '../components/FortressDefenseCanvas';
import type { NavSection, Severity } from '../types/xiphos';

const SEVERITY_COLORS: Record<Severity, string> = {
  Critical: '#B91C1C',
  High: '#B45309',
  Medium: '#B8860B',
  Low: '#15803D',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#FFFFFF',
  borderColor: '#E5DAC0',
  borderRadius: '8px',
  fontSize: '12px',
  color: '#181512',
  boxShadow: '0 4px 12px rgba(24, 21, 18, 0.08)',
};

export const OverviewView: React.FC = () => {
  const {
    threats,
    incidents,
    vulnerabilities,
    assets,
    networkFlows,
    malwareReports,
    phishingReports,
    playbookRules,
    healthScore,
    setActiveNav,
    promoteThreatToIncident,
  } = useXiphos();

  const metrics = useMemo(() => {
    const blocked = threats.filter((t) => t.status === 'Blocked' || t.status === 'Mitigated').length;
    const malware =
      threats.filter((t) => t.category === 'Malware' || t.category === 'Ransomware').length +
      malwareReports.filter((r) => r.riskLevel === 'Malicious' || r.riskLevel === 'Suspicious').length;
    const phishing =
      threats.filter((t) => t.category === 'Phishing').length +
      phishingReports.filter((r) => r.classification !== 'Safe').length;
    const critVulns = vulnerabilities.filter((v) => v.severity === 'Critical' || v.kevListed).length;
    const activeIncidents = incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length;
    const quarantinedHosts = assets.filter((a) => a.quarantineStatus === 'Quarantined').length;
    const totalEvents = threats.length + networkFlows.length + incidents.length;
    return { totalEvents, blocked, malware, phishing, critVulns, activeIncidents, quarantinedHosts };
  }, [threats, incidents, vulnerabilities, networkFlows, malwareReports, phishingReports, assets]);

  const categoryData = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of threats) counts.set(t.category, (counts.get(t.category) ?? 0) + 1);
    return Array.from(counts.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);
  }, [threats]);

  const severityData = useMemo(() => {
    const order: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
    return order.map((sev) => ({
      name: sev,
      value: threats.filter((t) => t.severity === sev).length,
      color: SEVERITY_COLORS[sev],
    }));
  }, [threats]);

  const timelineSeries = useMemo(() => {
    const slots = [
      { label: '00:00', minHour: 0, maxHour: 4 },
      { label: '04:00', minHour: 4, maxHour: 8 },
      { label: '08:00', minHour: 8, maxHour: 12 },
      { label: '12:00', minHour: 12, maxHour: 16 },
      { label: '16:00', minHour: 16, maxHour: 20 },
      { label: '20:00', minHour: 20, maxHour: 24 },
    ];
    return slots.map((slot) => {
      const bucket = threats.filter((t) => {
        const h = new Date(t.timestamp).getHours();
        return h >= slot.minHour && h < slot.maxHour;
      });
      const blocked = bucket.filter((t) => t.status === 'Blocked' || t.status === 'Mitigated').length;
      return {
        hour: slot.label,
        detected: bucket.length,
        blocked,
      };
    });
  }, [threats]);

  const recommendations = useMemo(() => {
    const list: { title: string; priority: Severity; action: string; nav: NavSection }[] = [];
    if (metrics.quarantinedHosts > 0) {
      list.push({
        title: `Review ${metrics.quarantinedHosts} host ${metrics.quarantinedHosts === 1 ? 'asset' : 'assets'} isolated in quarantine`,
        priority: 'Critical',
        action: 'Inspect Quarantined Assets',
        nav: 'assets',
      });
    }
    if (incidents.some((i) => i.priority === 'P1' && i.status !== 'Resolved')) {
      list.push({
        title: 'Contain open P1 critical security incidents',
        priority: 'Critical',
        action: 'Open Incident Response',
        nav: 'incidents',
      });
    }
    if (vulnerabilities.some((v) => v.kevListed)) {
      list.push({
        title: 'Patch CISA KEV actively exploited vulnerabilities',
        priority: 'Critical',
        action: 'Review Vulnerability Scanner',
        nav: 'vulnerabilities',
      });
    }
    if (!playbookRules.some((r) => r.enabled)) {
      list.push({
        title: 'Enable automated SOC playbooks for instant host quarantine on Critical AI threats',
        priority: 'High',
        action: 'Configure SOC Playbooks',
        nav: 'playbooks',
      });
    }
    if (assets.length === 0) {
      list.push({
        title: 'Register your authorized servers, endpoints, or domains',
        priority: 'Medium',
        action: 'Open Asset Management',
        nav: 'assets',
      });
    }
    if (threats.length === 0 && networkFlows.length === 0) {
      list.push({
        title: 'Ingest security logs, network flows, or sync live CISA KEV feeds',
        priority: 'Low',
        action: 'Open Log Analyzer',
        nav: 'logs',
      });
    }
    return list;
  }, [incidents, vulnerabilities, assets.length, threats.length, networkFlows.length, metrics.quarantinedHosts, playbookRules]);

  const activePlaybooksCount = useMemo(
    () => playbookRules.filter((r) => r.enabled).length,
    [playbookRules]
  );

  return (
    <div className="space-y-6">
      {/* Interactive Citadel Defense Motion Graphics Visualizer */}
      <FortressDefenseCanvas
        threats={threats}
        activePlaybooks={activePlaybooksCount}
        quarantinedHosts={metrics.quarantinedHosts}
        healthScore={healthScore.score}
        onNavigate={setActiveNav}
      />

      {/* Header & Security Health Banner */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8 xiphos-surface rounded-xl p-6 flex flex-col justify-between">
          <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
            <div className="min-w-0">
              <h1 className="font-display text-2xl font-bold text-[#1B1711] tracking-tight">
                Security Operations Command Center
              </h1>
              <p className="text-sm text-[#5C5344] mt-1">
                Unified telemetry across AI anomaly engines, network flows, endpoints, and threat intelligence.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setActiveNav('live-monitor')}
                className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#8C6200] text-[#FAF8F1] hover:bg-[#704E00] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Live Monitor
              </button>
              <button
                type="button"
                onClick={() => setActiveNav('reports')}
                className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#FAF8F1] border border-[#D8CBA8] text-[#1B1711] hover:border-[#996E00] hover:bg-[#EFE3BE] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Export Report
              </button>
            </div>
          </div>

          {/* 8 Security Overview KPIs in clean 4x2 grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-x-6 gap-y-5 mt-6 pt-6 border-t border-[#E6DDBE]">
            <div>
              <p className="text-xs text-[#5C5344]">Total Security Events</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
                {metrics.totalEvents}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Threats Detected</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#C26B00] mt-1">
                {threats.length}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Critical Vulnerabilities</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#B91C1C] mt-1">
                {metrics.critVulns}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Blocked / Mitigated</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#15803D] mt-1">
                {metrics.blocked}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Malware &amp; Ransomware</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
                {metrics.malware}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Phishing Attempts</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
                {metrics.phishing}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Active Incidents</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#B91C1C] mt-1">
                {metrics.activeIncidents}
              </p>
            </div>
            <div>
              <p className="text-xs text-[#5C5344]">Authorized Assets</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#785300] mt-1">
                {assets.length}
                {metrics.quarantinedHosts > 0 && (
                  <span className="text-xs font-semibold text-[#B91C1C] ml-1.5">
                    ({metrics.quarantinedHosts} isolated)
                  </span>
                )}
              </p>
            </div>
          </div>
        </div>

        {/* Security Health Score Panel */}
        <div className="xl:col-span-4 xiphos-surface rounded-xl p-6 flex flex-col justify-between">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-bold text-[#1B1711]">Security Health Score</h2>
              <p className="text-xs text-[#5C5344] mt-0.5">
                Live posture index computed from threats, incidents, CVEs &amp; assets
              </p>
            </div>
            <div className="text-right shrink-0 whitespace-nowrap">
              <span
                className={`font-mono tabular-nums text-3xl font-bold ${
                  healthScore.score >= 80
                    ? 'text-[#15803D]'
                    : healthScore.score >= 60
                      ? 'text-[#C26B00]'
                      : 'text-[#B91C1C]'
                }`}
              >
                {healthScore.score}
              </span>
              <span className="text-xs text-[#5C5344] font-mono"> / 100</span>
              <p className="text-xs text-[#57534E] font-mono font-medium whitespace-nowrap">Grade {healthScore.grade}</p>
            </div>
          </div>

          <div className="w-full h-2.5 bg-[#ECE4CE] rounded-full overflow-hidden my-4">
            <div
              className="h-full transition-all duration-300"
              style={{
                width: `${healthScore.score}%`,
                backgroundColor:
                  healthScore.score >= 80
                    ? '#B8860B'
                    : healthScore.score >= 60
                      ? '#B45309'
                      : '#B91C1C',
              }}
            />
          </div>

          <div className="space-y-2.5">
            {healthScore.factors.map((f) => (
              <div key={f.label} className="flex items-start justify-between gap-3 text-xs">
                <div>
                  <p className="text-[#1B1711] font-medium">{f.label}</p>
                  <p className="text-[#5C5344] text-[11px]">{f.detail}</p>
                </div>
                <span
                  className={`font-mono tabular-nums font-semibold shrink-0 ${
                    f.impact === 0 ? 'text-[#15803D]' : f.status === 'Critical' ? 'text-[#B91C1C]' : 'text-[#C26B00]'
                  }`}
                >
                  {f.impact === 0 ? '0 pts' : `${f.impact} pts`}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Charts Row: Threats Over Time + By Category + By Severity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 xiphos-surface rounded-xl p-5">
          <div className="mb-4">
            <h3 className="font-display text-sm font-bold text-[#1B1711]">Threat Activity Over Time</h3>
            <p className="text-xs text-[#5C5344] mt-0.5">Detected vs blocked events across 24h windows</p>
          </div>
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timelineSeries}>
                <defs>
                  <linearGradient id="detGradGold" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#B8860B" stopOpacity={0.42} />
                    <stop offset="95%" stopColor="#B8860B" stopOpacity={0.03} />
                  </linearGradient>
                  <linearGradient id="blkGradGreen" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#15803D" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#15803D" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#E8DFC8" />
                <XAxis dataKey="hour" stroke="#6B604C" fontSize={11} />
                <YAxis stroke="#6B604C" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Area type="monotone" dataKey="detected" name="Detected" stroke="#996E00" fill="url(#detGradGold)" strokeWidth={2} />
                <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#15803D" fill="url(#blkGradGreen)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-4 xiphos-surface rounded-xl p-5 flex flex-col">
          <div className="mb-4">
            <h3 className="font-display text-sm font-bold text-[#1B1711]">Threats by Category</h3>
            <p className="text-xs text-[#5C5344] mt-0.5">Distribution of active &amp; analyzed classifications</p>
          </div>
          {categoryData.length === 0 ? (
            <div className="flex-1 min-h-[220px] rounded-lg bg-[#FAF8F1] border border-[#E6DDBE] flex flex-col items-center justify-center text-center p-4">
              <p className="text-xs font-semibold text-[#1B1711]">No categorized threats yet</p>
              <p className="text-[11px] text-[#6B604C] mt-1 max-w-[220px]">
                Run a file scan, URL check, or log analysis to populate category distributions.
              </p>
            </div>
          ) : (
            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData} layout="vertical" margin={{ left: 6, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E8DFC8" horizontal={false} />
                  <XAxis type="number" stroke="#6B604C" fontSize={11} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" stroke="#5C5344" fontSize={11} width={132} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Events" fill="#B8860B" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="lg:col-span-3 xiphos-surface rounded-xl p-5 flex flex-col justify-between">
          <div>
            <h3 className="font-display text-sm font-bold text-[#1B1711]">Severity Breakdown</h3>
            <p className="text-xs text-[#5C5344] mt-0.5">Risk tier distribution</p>
          </div>
          {threats.length === 0 ? (
            <div className="h-[155px] my-2 rounded-lg bg-[#FAF8F1] border border-[#E6DDBE] flex items-center justify-center text-center px-3">
              <p className="text-xs text-[#6B604C]">0 active detections recorded</p>
            </div>
          ) : (
            <div className="h-[155px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={42}
                    outerRadius={66}
                    paddingAngle={3}
                  >
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="grid grid-cols-2 gap-2 text-xs">
            {severityData.map((s) => (
              <div key={s.name} className="flex items-center justify-between">
                <span className="text-[#57534E] flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-xs" style={{ backgroundColor: s.color }} />
                  {s.name}
                </span>
                <span className="font-mono tabular-nums text-[#1B1711] font-semibold">{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Global Threat Map */}
      <GlobalThreatMap threats={threats} />

      {/* Live Threat Activity Table + Recommendations & Timeline */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 xiphos-surface rounded-xl p-5">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div>
              <h3 className="font-display text-base font-bold text-[#1B1711]">Recent Threat Detections</h3>
              <p className="text-xs text-[#5C5344] mt-0.5">
                Real-time detections synchronized via WebSocket · Click Escalate to create an Incident
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActiveNav('live-monitor')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-[#785300] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              View all <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {threats.length === 0 ? (
            <div className="p-8 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-3">
              <p className="text-sm font-semibold text-[#1B1711]">No threat detections in workspace</p>
              <p className="text-xs text-[#5C5344] max-w-md mx-auto">
                Your environment starts completely clean. Upload a file for static malware inspection, analyze a suspicious URL, parse security logs, or stream telemetry into Live Monitor.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setActiveNav('malware')}
                  className="px-3 py-1.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer"
                >
                  Scan File
                </button>
                <button
                  type="button"
                  onClick={() => setActiveNav('phishing')}
                  className="px-3 py-1.5 rounded-lg bg-white border border-[#D8CBA8] text-[#1B1711] text-xs font-semibold hover:border-[#996E00] hover:bg-[#EFE3BE] cursor-pointer"
                >
                  Inspect URL
                </button>
                <button
                  type="button"
                  onClick={() => setActiveNav('logs')}
                  className="px-3 py-1.5 rounded-lg bg-white border border-[#D8CBA8] text-[#1B1711] text-xs font-semibold hover:border-[#996E00] hover:bg-[#EFE3BE] cursor-pointer"
                >
                  Analyze Logs
                </button>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#E6DDBE] text-[11px] text-[#5C5344] font-semibold">
                    <th className="py-2.5 pr-3">Severity / State</th>
                    <th className="py-2.5 pr-3">Detection</th>
                    <th className="py-2.5 pr-3">Source → Target</th>
                    <th className="py-2.5 pr-3">Status</th>
                    <th className="py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F2ECDB] text-xs">
                  {threats.slice(0, 6).map((t) => (
                    <tr key={t.id} className="hover:bg-[#F3EBD3]/60 transition-colors">
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <span
                          className="font-semibold"
                          style={{ color: SEVERITY_COLORS[t.severity] }}
                        >
                          {t.severity}
                        </span>
                        <span className="text-[#C7BA9C] mx-1.5">·</span>
                        <span className="font-mono text-[11px] text-[#5C5344]">{t.dataState}</span>
                      </td>
                      <td className="py-3 pr-3">
                        <p className="text-[#1B1711] font-medium">{t.title}</p>
                        <p className="text-[#5C5344] text-[11px] mt-0.5">
                          {t.category} · {t.mlModel} ({t.confidence}%)
                        </p>
                      </td>
                      <td className="py-3 pr-3 font-mono text-[11px] text-[#3F382E] whitespace-nowrap">
                        {t.sourceIp} → {t.targetAsset}
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap text-[#3F382E]">{t.status}</td>
                      <td className="py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={async () => {
                            await promoteThreatToIncident(t);
                            setActiveNav('incidents');
                          }}
                          className="text-xs text-[#785300] hover:text-[#1B1711] font-semibold cursor-pointer"
                        >
                          Escalate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Security Recommendations & Chronological Timeline */}
        <div className="xl:col-span-4 xiphos-surface rounded-xl p-5 flex flex-col justify-between gap-5">
          <div>
            <h3 className="font-display text-base font-bold text-[#1B1711]">Actionable Recommendations</h3>
            <p className="text-xs text-[#5C5344] mt-0.5">Prioritized defensive steps based on active posture</p>
            <div className="mt-4 space-y-3">
              {recommendations.map((rec, i) => (
                <div key={i} className="pb-3 border-b border-[#E6DDBE] last:border-0 last:pb-0">
                  <div className="flex items-start gap-2">
                    {rec.priority === 'Critical' ? (
                      <ShieldAlert className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
                    ) : (
                      <ShieldCheck className="w-4 h-4 text-[#8C6200] shrink-0 mt-0.5" />
                    )}
                    <div className="space-y-1">
                      <p className="text-xs text-[#1B1711] font-medium">{rec.title}</p>
                      <button
                        type="button"
                        onClick={() => setActiveNav(rec.nav)}
                        className="text-[11px] font-semibold text-[#785300] hover:underline cursor-pointer"
                      >
                        {rec.action} →
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-4 border-t border-[#E6DDBE]">
            <h4 className="font-display text-sm font-bold text-[#1B1711] mb-3">Security Timeline</h4>
            {threats.length === 0 ? (
              <p className="text-xs text-[#6B604C]">No timeline events recorded yet.</p>
            ) : (
              <div className="space-y-2.5">
                {threats.slice(0, 4).map((t) => (
                  <div key={t.id} className="flex items-start justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <p className="text-[#1B1711] font-medium truncate">{t.title}</p>
                      <p className="text-[11px] text-[#6B604C] font-mono">
                        {new Date(t.timestamp).toLocaleTimeString()} · {t.category}
                      </p>
                    </div>
                    <CheckCircle2 className="w-3.5 h-3.5 text-[#8C6200] shrink-0 mt-0.5" />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
