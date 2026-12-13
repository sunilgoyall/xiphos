import React, { useMemo, useState } from 'react';
import { Pause, Play, PlusCircle, Sparkles, ShieldAlert, ShieldOff, AlertCircle, CheckCircle2 } from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import type { AIThreatExplanation, DataState, Severity, ThreatEvent } from '../types/xiphos';

export const LiveMonitorView: React.FC = () => {
  const {
    threats,
    wsConnected,
    updateThreat,
    promoteThreatToIncident,
    triggerSimulatedThreatEvent,
    setActiveNav,
  } = useXiphos();

  const [paused, setPaused] = useState(false);
  const [pausedSnapshot, setPausedSnapshot] = useState<ThreatEvent[]>([]);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [stateFilter, setStateFilter] = useState<DataState | 'All'>('All');
  const [selected, setSelected] = useState<ThreatEvent | null>(threats[0] ?? null);
  const [aiExplanation, setAiExplanation] = useState<AIThreatExplanation | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const visibleThreats = paused ? pausedSnapshot : threats;
  const bufferedCount = paused ? Math.max(0, threats.length - pausedSnapshot.length) : 0;

  const filtered = useMemo(() => {
    return visibleThreats.filter((t) => {
      if (severityFilter !== 'All' && t.severity !== severityFilter) return false;
      if (stateFilter !== 'All' && t.dataState !== stateFilter) return false;
      return true;
    });
  }, [visibleThreats, severityFilter, stateFilter]);

  const activeThreat = selected
    ? visibleThreats.find((t) => t.id === selected.id) ?? filtered[0] ?? null
    : filtered[0] ?? null;

  const handleTogglePause = () => {
    if (!paused) {
      setPausedSnapshot(threats);
      setPaused(true);
    } else {
      setPaused(false);
      setPausedSnapshot([]);
    }
  };

  const handleExplain = async (threat: ThreatEvent) => {
    setExplaining(true);
    setExplainError(null);
    setAiExplanation(null);
    try {
      const resp = await fetch('/api/ai/explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          threat: {
            title: threat.title,
            category: threat.category,
            severity: threat.severity,
            sourceIp: threat.sourceIp,
            targetAsset: threat.targetAsset,
            mlModel: threat.mlModel,
            confidence: threat.confidence,
            evidenceSummary: threat.evidenceSummary,
            dataState: threat.dataState,
          },
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'AI explanation request failed.');
      setAiExplanation(data);
      await updateThreat(threat.id, { aiExplanation: data });
    } catch (err) {
      setExplainError(err instanceof Error ? err.message : 'Unable to generate AI explanation.');
    } finally {
      setExplaining(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Live Threat Monitor</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Real-time WebSocket event stream ({wsConnected ? 'WebSocket Connected' : 'Reconnecting'}) · Distinguish LIVE, ANALYZED, and DEMO telemetry
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleTogglePause}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-white border border-[#D8CBA8] text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer whitespace-nowrap shrink-0"
          >
            {paused ? <Play className="w-3.5 h-3.5 text-[#15803D]" /> : <Pause className="w-3.5 h-3.5 text-[#C26B00]" />}
            {paused
              ? bufferedCount > 0
                ? `Resume Stream (${bufferedCount} buffered)`
                : 'Resume Stream'
              : 'Pause Stream'}
          </button>

          <button
            type="button"
            onClick={async () => {
              await triggerSimulatedThreatEvent();
              setToast('Dispatched on-demand drill event over WebSocket.');
              setTimeout(() => setToast(null), 3500);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#8C6200] text-[#FAF8F1] hover:bg-[#704E00] cursor-pointer whitespace-nowrap shrink-0"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            Trigger Drill Event
          </button>
        </div>
      </div>

      {toast && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
          {toast}
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-1 p-1 bg-white border border-[#DDD2B6] rounded-lg">
          {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                severityFilter === sev
                  ? 'bg-[#EFE3BE] text-[#634300]'
                  : 'text-[#5C5344] hover:text-[#1B1711]'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1 p-1 bg-white border border-[#DDD2B6] rounded-lg">
          {(['All', 'LIVE', 'ANALYZED', 'DEMO'] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStateFilter(st)}
              className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                stateFilter === st
                  ? 'bg-[#1B1610] text-white'
                  : 'text-[#5C5344] hover:text-[#1B1711]'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Stream Table */}
        <div className="xl:col-span-7 xiphos-surface rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#DDD2B6] text-[11px] font-semibold text-[#5C5344] bg-[#FAF8F1]">
                  <th className="py-3 px-4">Time / State</th>
                  <th className="py-3 px-3">Threat Event</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">Source IP</th>
                  <th className="py-3 px-4 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F2ECDB] text-xs">
                {filtered.map((t) => {
                  const isSel = activeThreat?.id === t.id;
                  return (
                    <tr
                      key={t.id}
                      onClick={() => {
                        setSelected(t);
                        setAiExplanation(t.aiExplanation ?? null);
                        setExplainError(null);
                      }}
                      className={`cursor-pointer transition-colors ${
                        isSel ? 'bg-[#EFE3BE]/75' : 'hover:bg-[#FAF8F1]'
                      }`}
                    >
                      <td className="py-3 px-4 font-mono text-[11px] text-[#5C5344] whitespace-nowrap">
                        {new Date(t.timestamp).toLocaleTimeString()} · {t.dataState}
                      </td>
                      <td className="py-3 px-3">
                        <p className="text-[#1B1711] font-medium">{t.title}</p>
                        <p className="text-[11px] text-[#5C5344]">
                          {t.category} · {t.targetAsset}
                        </p>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap font-semibold">
                        <span
                          className={
                            t.severity === 'Critical'
                              ? 'text-[#B91C1C]'
                              : t.severity === 'High'
                                ? 'text-[#C26B00]'
                                : t.severity === 'Medium'
                                  ? 'text-[#785300]'
                                  : 'text-[#15803D]'
                          }
                        >
                          {t.severity}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px] text-[#3F382E] whitespace-nowrap">
                        {t.sourceIp}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap text-[#3F382E]">
                        <div>{t.status}</div>
                        {t.quarantinedAssetName && (
                          <div className="text-[10px] font-mono font-semibold text-[#B91C1C]">
                            Host Quarantined
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-12 px-4 text-center text-[#6B604C]">
                      No live threat events recorded yet. Analyze a file, URL, or log stream, or trigger an on-demand drill event above.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Threat Inspector & Gemini AI Explanation */}
        <div className="xl:col-span-5 xiphos-surface rounded-xl p-5 space-y-5">
          {!activeThreat ? (
            <div className="py-10 text-center space-y-1.5">
              <p className="text-sm font-semibold text-[#1B1711]">No Threat Event Selected</p>
              <p className="text-xs text-[#5C5344]">
                Select an event from the live stream to inspect evidence, escalate to an incident, or generate a Gemini AI explanation.
              </p>
            </div>
          ) : (
            <>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs font-mono text-[#5C5344]">
                  <span>
                    {activeThreat.id} · {activeThreat.dataState} · {activeThreat.region} ({activeThreat.countryCode})
                  </span>
                  <span
                    className={
                      activeThreat.severity === 'Critical'
                        ? 'text-[#B91C1C] font-semibold'
                        : activeThreat.severity === 'High'
                          ? 'text-[#C26B00] font-semibold'
                          : 'text-[#785300] font-semibold'
                    }
                  >
                    {activeThreat.severity}
                  </span>
                </div>
                <h2 className="font-display text-lg font-bold text-[#1B1711]">{activeThreat.title}</h2>
                <p className="text-xs text-[#3F382E] leading-relaxed">{activeThreat.evidenceSummary}</p>
                {activeThreat.quarantinedAssetName && (
                  <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900 flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      <ShieldOff className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
                      <div>
                        <p className="font-bold">
                          Automated Host Quarantine Executed: {activeThreat.quarantinedAssetName}
                        </p>
                        {activeThreat.triggeredPlaybookName && (
                          <p className="text-[11px] text-red-800 mt-0.5">
                            Triggered by playbook "{activeThreat.triggeredPlaybookName}"
                          </p>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setActiveNav('assets')}
                      className="text-[11px] font-semibold text-[#B91C1C] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Inspect Host →
                    </button>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3 py-3 border-y border-[#E6DDBE] text-xs">
                <div>
                  <span className="text-[#6B604C]">Source IP</span>
                  <p className="font-mono text-[#1B1711] font-medium mt-0.5">{activeThreat.sourceIp}</p>
                </div>
                <div>
                  <span className="text-[#6B604C]">Target Asset</span>
                  <p className="font-mono text-[#1B1711] font-medium mt-0.5">{activeThreat.targetAsset}</p>
                </div>
                <div>
                  <span className="text-[#6B604C]">Detection Model</span>
                  <p className="text-[#1B1711] font-medium mt-0.5">{activeThreat.mlModel}</p>
                </div>
                <div>
                  <span className="text-[#6B604C]">Confidence</span>
                  <p className="font-mono text-[#785300] font-semibold mt-0.5">{activeThreat.confidence}%</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={explaining}
                  onClick={() => handleExplain(activeThreat)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#8C6200] text-[#FAF8F1] hover:bg-[#704E00] disabled:opacity-60 cursor-pointer"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {explaining ? 'Analyzing with Gemini...' : 'AI Explain Threat'}
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    await promoteThreatToIncident(activeThreat);
                    setActiveNav('incidents');
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#FAF8F1] border border-[#D8CBA8] text-[#1B1711] hover:border-[#DC2626] hover:bg-red-50 cursor-pointer"
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-[#B91C1C]" />
                  Promote to Incident
                </button>
                <button
                  type="button"
                  onClick={() => updateThreat(activeThreat.id, { status: 'Blocked' })}
                  className="px-3 py-2 rounded-lg text-xs font-semibold bg-[#FAF8F1] border border-[#D8CBA8] text-[#3F382E] hover:text-[#1B1711] hover:border-[#996E00] cursor-pointer"
                >
                  Mark Blocked
                </button>
              </div>

              {explainError && (
                <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
                  <span>{explainError}</span>
                </div>
              )}

              {(aiExplanation || activeThreat.aiExplanation) && (() => {
                const exp = aiExplanation || activeThreat.aiExplanation!;
                return (
                  <div className="space-y-3 pt-3 border-t border-[#E6DDBE] text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-[#785300]">AI-Generated Threat Explanation</span>
                      <span className="font-mono text-[11px] text-[#6B604C]">{exp.generatedBy}</span>
                    </div>
                    <p className="text-[11px] text-[#634300] bg-[#F5ECD2] border border-[#B8860B]/40 rounded-md p-2">
                      {exp.disclaimer}
                    </p>
                    <div>
                      <p className="text-[#5C5344] font-semibold">1. What happened</p>
                      <p className="text-[#1B1711] mt-0.5 leading-relaxed">{exp.whatHappened}</p>
                    </div>
                    <div>
                      <p className="text-[#5C5344] font-semibold">2. Why it is suspicious</p>
                      <p className="text-[#1B1711] mt-0.5 leading-relaxed">{exp.whySuspicious}</p>
                    </div>
                    <div>
                      <p className="text-[#5C5344] font-semibold">3. Threat classification</p>
                      <p className="text-[#1B1711] mt-0.5">{exp.threatType}</p>
                    </div>
                    <div>
                      <p className="text-[#5C5344] font-semibold">4. Severity assessment</p>
                      <p className="text-[#1B1711] mt-0.5">{exp.severityAssessment}</p>
                    </div>
                    <div>
                      <p className="text-[#5C5344] font-semibold">5. Verified supporting evidence</p>
                      <ul className="list-disc pl-4 mt-1 space-y-1 text-[#3F382E]">
                        {exp.supportingEvidence.map((ev, idx) => (
                          <li key={idx}>{ev}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="text-[#5C5344] font-semibold">6. Recommended defensive actions</p>
                      <ul className="list-disc pl-4 mt-1 space-y-1 text-[#15803D]">
                        {exp.recommendedActions.map((act, idx) => (
                          <li key={idx}>{act}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                );
              })()}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
