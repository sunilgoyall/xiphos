import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  CalendarClock,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  Play,
  Sparkles,
  AlertTriangle,
} from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import {
  buildExecutiveSummaryData,
  computeNextScheduledRun,
  exportExecutiveSummaryPdf,
  type AutoExportCadence,
  type AutoExportScheduleConfig,
  type ExecutiveAiBrief,
  type ExecutiveExportRecord,
  type ExecutiveSummaryInput,
  type ReportingPeriod,
} from '../lib/executiveSummaryPdf';

const SCHEDULE_STORAGE_KEY = 'xiphos_exec_pdf_schedule_v1';
const HISTORY_STORAGE_KEY = 'xiphos_exec_pdf_history_v1';

const REPORTING_PERIODS: ReportingPeriod[] = [
  'Last 24 Hours',
  'Last 7 Days',
  'Last 30 Days',
  'Quarterly Board Review',
];

const CADENCE_OPTIONS: { value: AutoExportCadence; label: string }[] = [
  { value: 'off', label: 'Off (Manual only)' },
  { value: 'daily', label: 'Daily at 08:00' },
  { value: 'weekly', label: 'Weekly (Mondays 08:00)' },
  { value: 'monthly', label: 'Monthly (1st at 08:00)' },
];

function loadSchedule(): AutoExportScheduleConfig {
  try {
    const raw = localStorage.getItem(SCHEDULE_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as AutoExportScheduleConfig;
      return {
        enabled: Boolean(parsed.enabled),
        cadence: parsed.cadence ?? 'off',
        reportingPeriod: parsed.reportingPeriod ?? 'Last 7 Days',
        includeAiNarrative: parsed.includeAiNarrative ?? true,
        lastRunAt: parsed.lastRunAt ?? null,
        nextRunAt: parsed.nextRunAt ?? null,
      };
    }
  } catch {
    // ignore storage errors
  }
  return {
    enabled: false,
    cadence: 'off',
    reportingPeriod: 'Last 7 Days',
    includeAiNarrative: true,
    lastRunAt: null,
    nextRunAt: null,
  };
}

function loadHistory(): ExecutiveExportRecord[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as ExecutiveExportRecord[];
      if (Array.isArray(parsed)) return parsed.slice(0, 8);
    }
  } catch {
    // ignore storage errors
  }
  return [];
}

export const ExecutiveSummaryReportCard: React.FC = () => {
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
    integrations,
    recordAudit,
  } = useXiphos();

  const [schedule, setSchedule] = useState<AutoExportScheduleConfig>(() => loadSchedule());
  const [history, setHistory] = useState<ExecutiveExportRecord[]>(() => loadHistory());
  const [busy, setBusy] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{
    type: 'success' | 'info';
    text: string;
  } | null>(null);
  const [aiBrief, setAiBrief] = useState<ExecutiveAiBrief | null>(null);
  const runningRef = useRef(false);

  const geminiConfigured = integrations.some((i) => i.id === 'gemini' && i.configured);

  const summaryInput: ExecutiveSummaryInput = useMemo(
    () => ({
      organizationName: settings.organizationName,
      generatedBy: user?.email ?? 'operator@xiphos.local',
      reportingPeriod: schedule.reportingPeriod,
      healthScore,
      threats,
      incidents,
      vulnerabilities,
      assets,
      malwareReports,
      phishingReports,
      networkFlows,
    }),
    [
      settings.organizationName,
      user?.email,
      schedule.reportingPeriod,
      healthScore,
      threats,
      incidents,
      vulnerabilities,
      assets,
      malwareReports,
      phishingReports,
      networkFlows,
    ]
  );

  const preview = useMemo(() => buildExecutiveSummaryData(summaryInput), [summaryInput]);

  useEffect(() => {
    try {
      localStorage.setItem(SCHEDULE_STORAGE_KEY, JSON.stringify(schedule));
    } catch {
      // ignore
    }
  }, [schedule]);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // ignore
    }
  }, [history]);

  const runExecutiveExport = useCallback(
    async (trigger: 'Manual' | 'Automated Schedule') => {
      if (runningRef.current) return;
      runningRef.current = true;
      setBusy(true);
      setStatusBanner(null);

      try {
        let fetchedBrief: ExecutiveAiBrief | null = null;
        let usedAi = false;

        if (schedule.includeAiNarrative && geminiConfigured) {
          try {
            const resp = await fetch('/api/ai/executive-summary', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                organizationName: summaryInput.organizationName,
                reportingPeriod: summaryInput.reportingPeriod,
                healthScore: healthScore.score,
                grade: healthScore.grade,
                totalThreats: threats.length,
                criticalThreats: preview.severityCounts.Critical,
                highThreats: preview.severityCounts.High,
                mitigationRatePct: preview.mitigationRatePct,
                openIncidents: preview.openIncidents.length,
                p1Incidents: preview.p1IncidentsCount,
                kevCount: preview.kevVulnerabilities.length,
                totalCves: vulnerabilities.length,
                authorizedAssets: assets.length,
                topThreats: threats
                  .slice(0, 6)
                  .map((t) => `[${t.severity}/${t.dataState}] ${t.title} (${t.status})`),
                topIncidents: preview.openIncidents
                  .slice(0, 5)
                  .map((i) => `[${i.priority}/${i.status}] ${i.title}`),
              }),
            });
            if (resp.ok) {
              fetchedBrief = (await resp.json()) as ExecutiveAiBrief;
              usedAi = true;
              setAiBrief(fetchedBrief);
            }
          } catch {
            // Gracefully fall back to grounded deterministic telemetry narrative
          }
        }

        const result = exportExecutiveSummaryPdf(summaryInput, fetchedBrief);
        const nowIso = new Date().toISOString();

        const record: ExecutiveExportRecord = {
          id: `EXEC-${Date.now()}`,
          filename: result.filename,
          generatedAt: nowIso,
          reportingPeriod: summaryInput.reportingPeriod,
          trigger,
          aiEnhanced: usedAi,
          healthScore: healthScore.score,
          grade: healthScore.grade,
        };
        setHistory((prev) => [record, ...prev].slice(0, 8));

        if (trigger === 'Automated Schedule') {
          setSchedule((prev) => ({
            ...prev,
            lastRunAt: nowIso,
            nextRunAt: computeNextScheduledRun(prev.cadence, new Date()),
          }));
        }

        await recordAudit(
          'EXECUTIVE_PDF_EXPORTED',
          result.filename,
          'Success',
          `${trigger} Executive Summary PDF (${summaryInput.reportingPeriod}, ${result.pageCount} page(s), ${usedAi ? 'AI-synthesized' : 'Telemetry summary'}).`
        );

        setStatusBanner({
          type: 'success',
          text: `Exported ${result.filename} (${result.pageCount} page${result.pageCount === 1 ? '' : 's'}${usedAi ? ' · AI Executive Briefing included' : ' · Telemetry Summary'}).`,
        });
      } finally {
        setBusy(false);
        runningRef.current = false;
      }
    },
    [
      schedule.includeAiNarrative,
      geminiConfigured,
      summaryInput,
      healthScore.score,
      healthScore.grade,
      threats,
      preview.severityCounts.Critical,
      preview.severityCounts.High,
      preview.mitigationRatePct,
      preview.openIncidents,
      preview.p1IncidentsCount,
      preview.kevVulnerabilities.length,
      vulnerabilities.length,
      assets.length,
      recordAudit,
    ]
  );

  // Automatic scheduled export check every 60 seconds when enabled
  useEffect(() => {
    if (!schedule.enabled || schedule.cadence === 'off' || !schedule.nextRunAt) return;
    const checkDue = () => {
      if (!schedule.nextRunAt) return;
      if (Date.now() >= new Date(schedule.nextRunAt).getTime()) {
        void runExecutiveExport('Automated Schedule');
      }
    };
    checkDue();
    const timer = setInterval(checkDue, 60_000);
    return () => clearInterval(timer);
  }, [schedule.enabled, schedule.cadence, schedule.nextRunAt, runExecutiveExport]);

  const handleCadenceChange = (cadence: AutoExportCadence) => {
    const enabled = cadence !== 'off';
    const nextRunAt = computeNextScheduledRun(cadence, new Date());
    setSchedule((prev) => ({
      ...prev,
      enabled,
      cadence,
      nextRunAt,
    }));
    setStatusBanner({
      type: 'info',
      text: enabled && nextRunAt
        ? `Automated Executive Summary PDF schedule active (${CADENCE_OPTIONS.find((c) => c.value === cadence)?.label}). Next export: ${new Date(nextRunAt).toLocaleString()}.`
        : 'Automated Executive Summary PDF schedule paused.',
    });
  };

  const totalSev = Math.max(1, threats.length);
  const postureColor =
    healthScore.score >= 80
      ? 'text-[#15803D]'
      : healthScore.score >= 60
        ? 'text-[#C26B00]'
        : 'text-[#B91C1C]';

  return (
    <section
      aria-label="Automated Executive Summary PDF Export"
      className="xiphos-surface rounded-xl p-6 border border-[#B8860B]/50 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 border-b border-[#E6DDBE] pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-[#785300]">
            <FileCheck2 className="w-4 h-4 text-[#8C6200]" />
            <span>BOARD-READY EXECUTIVE BRIEFING</span>
          </div>
          <h2 className="font-display text-lg font-bold text-[#1B1711] mt-1">
            Automated Executive Summary PDF Export
          </h2>
          <p className="text-xs text-[#5C5344] mt-0.5">
            Generates a branded multi-page executive PDF with posture gauge, vector severity charts, CISA KEV exposure, and prioritized remediation.
          </p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={() => void runExecutiveExport('Manual')}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
        >
          <Download className="w-4 h-4" />
          {busy ? 'Compiling Executive PDF...' : 'Export Executive Summary PDF'}
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Configuration & Automation Schedule */}
        <div className="xl:col-span-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="exec-period" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                Reporting Window
              </label>
              <select
                id="exec-period"
                value={schedule.reportingPeriod}
                onChange={(e) =>
                  setSchedule((prev) => ({
                    ...prev,
                    reportingPeriod: e.target.value as ReportingPeriod,
                  }))
                }
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00]"
              >
                {REPORTING_PERIODS.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="exec-cadence" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                Automated Export Schedule
              </label>
              <select
                id="exec-cadence"
                value={schedule.cadence}
                onChange={(e) => handleCadenceChange(e.target.value as AutoExportCadence)}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00]"
              >
                {CADENCE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <label className="flex items-start gap-2.5 p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] cursor-pointer">
            <input
              type="checkbox"
              checked={schedule.includeAiNarrative}
              onChange={(e) =>
                setSchedule((prev) => ({ ...prev, includeAiNarrative: e.target.checked }))
              }
              className="accent-[#8C6200] mt-0.5"
            />
            <div className="text-xs">
              <p className="text-[#1B1711] font-medium flex items-center gap-1.5">
                <Sparkles className="w-3.5 h-3.5 text-[#8C6200]" />
                Include AI-Synthesized Executive Narrative
              </p>
              <p className="text-[11px] text-[#5C5344] mt-0.5">
                {geminiConfigured
                  ? 'Gemini AI Executive Layer active — synthesizes board headline & priorities strictly from live SOC metrics.'
                  : 'Gemini backend unconfigured — uses deterministic telemetry summary automatically.'}
              </p>
            </div>
          </label>

          {/* Automated Schedule Status Box */}
          <div className="p-3.5 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="flex items-center gap-1.5 font-semibold text-[#1B1711]">
                <CalendarClock className="w-4 h-4 text-[#8C6200]" />
                Automation Scheduler
              </span>
              <span
                className={`font-mono text-[11px] font-semibold ${
                  schedule.enabled ? 'text-[#15803D]' : 'text-[#6B604C]'
                }`}
              >
                {schedule.enabled ? 'ACTIVE' : 'PAUSED'}
              </span>
            </div>

            <div className="text-[11px] text-[#5C5344] space-y-1 font-mono">
              <p>
                Next automated export:{' '}
                <span className="text-[#1B1711] font-medium">
                  {schedule.nextRunAt ? new Date(schedule.nextRunAt).toLocaleString() : 'Not scheduled'}
                </span>
              </p>
              <p>
                Last automated run:{' '}
                <span className="text-[#1B1711] font-medium">
                  {schedule.lastRunAt ? new Date(schedule.lastRunAt).toLocaleString() : 'None yet'}
                </span>
              </p>
            </div>

            <button
              type="button"
              disabled={busy}
              onClick={() => void runExecutiveExport('Automated Schedule')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white border border-[#D8CBA8] text-[11px] font-semibold text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] disabled:opacity-60 cursor-pointer"
            >
              <Play className="w-3 h-3 text-[#15803D]" />
              Run Automated Export Now
            </button>
          </div>

          {statusBanner && (
            <div
              role="status"
              className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                statusBanner.type === 'success'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                  : 'bg-[#F5ECD2] border-[#B8860B]/50 text-[#634300]'
              }`}
            >
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#15803D]" />
              <span className="break-all">{statusBanner.text}</span>
            </div>
          )}
        </div>

        {/* Right: Live Executive Brief Preview */}
        <div className="xl:col-span-7 bg-[#FAF8F1] border border-[#DDD2B6] rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#DDD2B6] pb-3">
            <div>
              <p className="font-mono text-[11px] font-semibold text-[#785300]">
                LIVE PDF PREVIEW · {schedule.reportingPeriod.toUpperCase()}
              </p>
              <p className="text-sm font-bold text-[#1B1711] mt-0.5">
                {aiBrief?.boardHeadline || `${settings.organizationName} — ${preview.postureLabel}`}
              </p>
            </div>
            <div className="text-right shrink-0 whitespace-nowrap">
              <span className={`font-mono text-2xl font-bold ${postureColor}`}>{healthScore.score}</span>
              <span className="font-mono text-xs text-[#5C5344]"> / 100</span>
              <p className="font-mono text-[11px] text-[#5C5344]">Grade {healthScore.grade}</p>
            </div>
          </div>

          {/* 4 Executive Snapshot Metrics */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <span className="text-[#6B604C]">Threats / Critical</span>
              <p className="font-mono text-base font-semibold text-[#1B1711] mt-0.5">
                {threats.length}{' '}
                <span className="text-[#B91C1C] text-xs">({preview.severityCounts.Critical} crit)</span>
              </p>
            </div>
            <div>
              <span className="text-[#6B604C]">Active Incidents</span>
              <p className="font-mono text-base font-semibold text-[#1B1711] mt-0.5">
                {preview.openIncidents.length}{' '}
                <span className="text-[#C26B00] text-xs">({preview.p1IncidentsCount} P1)</span>
              </p>
            </div>
            <div>
              <span className="text-[#6B604C]">CISA KEV / CVEs</span>
              <p className="font-mono text-base font-semibold text-[#1B1711] mt-0.5">
                {preview.kevVulnerabilities.length} / {vulnerabilities.length}
              </p>
            </div>
            <div>
              <span className="text-[#6B604C]">Mitigation Rate</span>
              <p className="font-mono text-base font-semibold text-[#15803D] mt-0.5">
                {preview.mitigationRatePct}%
              </p>
            </div>
          </div>

          {/* Severity Distribution Bar */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-[#5C5344]">
              <span>Severity Distribution Packaged in PDF Charts</span>
              <span className="font-mono">
                C:{preview.severityCounts.Critical} · H:{preview.severityCounts.High} · M:{preview.severityCounts.Medium} · L:{preview.severityCounts.Low}
              </span>
            </div>
            <div className="h-2 w-full rounded-full overflow-hidden bg-[#E8DFC8] flex">
              <div
                style={{ width: `${(preview.severityCounts.Critical / totalSev) * 100}%` }}
                className="bg-[#B91C1C]"
              />
              <div
                style={{ width: `${(preview.severityCounts.High / totalSev) * 100}%` }}
                className="bg-[#D97706]"
              />
              <div
                style={{ width: `${(preview.severityCounts.Medium / totalSev) * 100}%` }}
                className="bg-[#B8860B]"
              />
              <div
                style={{ width: `${(preview.severityCounts.Low / totalSev) * 100}%` }}
                className="bg-[#15803D]"
              />
            </div>
          </div>

          {/* Narrative Preview */}
          <p className="text-xs text-[#3F382E] leading-relaxed">
            {aiBrief?.executiveNarrative || preview.executiveNarrative}
          </p>

          {/* Key Highlights */}
          <div className="space-y-1.5 pt-2 border-t border-[#DDD2B6]">
            <p className="text-[11px] font-semibold text-[#1B1711] flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-[#C26B00]" />
              Executive Highlights Included
            </p>
            <ul className="space-y-1 text-[11px] text-[#57534E] list-disc pl-4">
              {(aiBrief?.keyRiskHighlights ?? preview.keyRiskHighlights).slice(0, 3).map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          {/* Recent Executive Exports History */}
          {history.length > 0 && (
            <div className="pt-3 border-t border-[#DDD2B6] space-y-2">
              <p className="text-[11px] font-semibold text-[#1B1711] flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-[#8C6200]" />
                Recent Executive PDF Exports ({history.length})
              </p>
              <div className="space-y-1.5 max-h-32 overflow-y-auto pr-1">
                {history.map((rec) => (
                  <div
                    key={rec.id}
                    className="flex flex-wrap items-center justify-between gap-2 text-[11px] py-1.5 px-2.5 rounded bg-white border border-[#DDD2B6]"
                  >
                    <span className="font-mono text-[#1B1711] truncate">{rec.filename}</span>
                    <span className="font-mono text-[#5C5344] whitespace-nowrap">
                      {rec.trigger} · {rec.aiEnhanced ? 'AI' : 'Telemetry'} · {new Date(rec.generatedAt).toLocaleTimeString()}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
