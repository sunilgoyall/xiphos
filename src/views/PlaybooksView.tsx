import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Pause,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Zap,
} from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import {
  PLAYBOOK_PRESETS,
  PLAYBOOK_THREAT_CATEGORIES,
} from '../engine/playbookEngine';
import type { PlaybookRuleInput, ThreatCategory } from '../types/xiphos';

export const PlaybooksView: React.FC = () => {
  const {
    user,
    assets,
    playbookRules,
    playbookExecutions,
    addPlaybookRule,
    togglePlaybookRule,
    removePlaybookRule,
    releaseAssetQuarantine,
    simulateCriticalAiThreatForHost,
    setActiveNav,
  } = useXiphos();

  const canModify = user?.role === 'Administrator' || user?.role === 'Security Analyst';

  const [showBuilder, setShowBuilder] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [minSeverity, setMinSeverity] = useState<'Critical' | 'High'>('Critical');
  const [minConfidence, setMinConfidence] = useState<number>(85);
  const [selectedCategories, setSelectedCategories] = useState<ThreatCategory[]>([]);
  const [autoRegisterUnknownHost, setAutoRegisterUnknownHost] = useState(true);
  const [includeDemoEvents, setIncludeDemoEvents] = useState(true);
  const [quarantineHost, setQuarantineHost] = useState(true);
  const [createP1Incident, setCreateP1Incident] = useState(true);
  const [blockThreat, setBlockThreat] = useState(true);
  const [notifySoc, setNotifySoc] = useState(true);

  const [testTargetHost, setTestTargetHost] = useState('');
  const [runningTest, setRunningTest] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  const activeRulesCount = useMemo(
    () => playbookRules.filter((r) => r.enabled).length,
    [playbookRules]
  );

  const quarantinedAssets = useMemo(
    () => assets.filter((a) => a.quarantineStatus === 'Quarantined'),
    [assets]
  );

  const onlineAssets = useMemo(
    () => assets.filter((a) => a.quarantineStatus !== 'Quarantined'),
    [assets]
  );

  const toggleCategory = (cat: ThreatCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const resetForm = () => {
    setName('');
    setDescription('');
    setMinSeverity('Critical');
    setMinConfidence(85);
    setSelectedCategories([]);
    setAutoRegisterUnknownHost(true);
    setIncludeDemoEvents(true);
    setQuarantineHost(true);
    setCreateP1Incident(true);
    setBlockThreat(true);
    setNotifySoc(true);
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const payload: PlaybookRuleInput = {
      name,
      description:
        description.trim() ||
        `Automatically contain compromised host assets upon ${minSeverity}+ AI classification (>= ${minConfidence}% confidence).`,
      minSeverity,
      minConfidence,
      categories: selectedCategories,
      autoRegisterUnknownHost,
      includeDemoEvents,
      actions: {
        quarantineHost,
        createP1Incident,
        blockThreat,
        notifySoc,
      },
    };
    try {
      const created = await addPlaybookRule(payload);
      resetForm();
      setShowBuilder(false);
      setFeedback({
        type: 'ok',
        msg: `Playbook rule "${created.name}" is now active and monitoring AI threat classifications.`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Unable to save playbook rule.',
      });
    }
  };

  const handleActivatePreset = async (presetId: string) => {
    const preset = PLAYBOOK_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setFeedback(null);
    try {
      const created = await addPlaybookRule(preset.config);
      setFeedback({
        type: 'ok',
        msg: `Activated playbook "${created.name}".`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Unable to activate playbook template.',
      });
    }
  };

  const handleRunCriticalTest = async () => {
    setRunningTest(true);
    setFeedback(null);
    try {
      const threat = await simulateCriticalAiThreatForHost(testTargetHost);
      if (threat.quarantinedAssetName) {
        setFeedback({
          type: 'ok',
          msg: `Playbook "${threat.triggeredPlaybookName}" instantly quarantined host ${threat.quarantinedAssetName} upon Critical AI classification (${threat.confidence}% confidence).`,
        });
      } else if (activeRulesCount === 0) {
        setFeedback({
          type: 'err',
          msg: `Critical AI threat logged for ${threat.targetAsset}, but no active SOC playbook rules are enabled yet. Activate or create a playbook rule below.`,
        });
      } else {
        setFeedback({
          type: 'ok',
          msg: `Critical AI threat logged for ${threat.targetAsset}. Check your rule's host scope or confidence settings if quarantine did not trigger.`,
        });
      }
    } catch (err) {
      setFeedback({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Unable to run critical AI classification drill.',
      });
    } finally {
      setRunningTest(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">
            Automated SOC Playbooks
          </h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            SOAR containment rules that instantly quarantine compromised host assets upon critical AI threat classification
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {canModify && (
            <button
              type="button"
              onClick={() => setShowBuilder((v) => !v)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer whitespace-nowrap shrink-0"
            >
              <Plus className="w-4 h-4" />
              {showBuilder ? 'Close Rule Builder' : 'New Playbook Rule'}
            </button>
          )}
        </div>
      </div>

      {/* KPI Summary Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Active Playbook Rules</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#15803D] mt-1">
            {activeRulesCount}
            <span className="text-xs font-normal text-[#6B604C]"> / {playbookRules.length}</span>
          </p>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Quarantined Host Assets</p>
          <div className="flex items-baseline justify-between mt-1">
            <p
              className={`font-mono tabular-nums text-2xl font-semibold ${
                quarantinedAssets.length > 0 ? 'text-[#B91C1C]' : 'text-[#1B1711]'
              }`}
            >
              {quarantinedAssets.length}
            </p>
            <button
              type="button"
              onClick={() => setActiveNav('assets')}
              className="text-[11px] font-semibold text-[#785300] hover:underline cursor-pointer"
            >
              View Assets →
            </button>
          </div>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Automated Executions</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#785300] mt-1">
            {playbookExecutions.length}
          </p>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Last Automated Containment</p>
          <p className="font-mono text-sm font-semibold text-[#1B1711] mt-2 truncate">
            {playbookExecutions[0]
              ? new Date(playbookExecutions[0].timestamp).toLocaleTimeString()
              : 'None yet'}
          </p>
        </div>
      </div>

      {feedback && (
        <div
          role={feedback.type === 'err' ? 'alert' : 'status'}
          className={`p-3.5 rounded-lg text-xs flex items-start gap-2 border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-800'
          }`}
        >
          {feedback.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
          )}
          <span>{feedback.msg}</span>
        </div>
      )}

      {/* Playbook Rule Builder */}
      {showBuilder && canModify && (
        <form onSubmit={handleCreateRule} className="xiphos-surface rounded-xl p-5 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-bold text-[#1B1711]">
                Create Automated Containment Rule
              </h2>
              <p className="text-xs text-[#5C5344] mt-0.5">
                Define AI threat classification thresholds and automated host quarantine actions
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-6">
              <label htmlFor="pb-name" className="block text-xs font-medium text-[#3F382E] mb-1">
                Playbook Rule Name
              </label>
              <input
                id="pb-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Auto-Quarantine Compromised Hosts on Critical AI Alert"
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
              />
            </div>

            <div className="md:col-span-3">
              <label htmlFor="pb-severity" className="block text-xs font-medium text-[#3F382E] mb-1">
                Trigger Severity
              </label>
              <select
                id="pb-severity"
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as 'Critical' | 'High')}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711]"
              >
                <option value="Critical">Critical Only</option>
                <option value="High">Critical &amp; High</option>
              </select>
            </div>

            <div className="md:col-span-3">
              <label
                htmlFor="pb-confidence"
                className="flex items-center justify-between text-xs font-medium text-[#3F382E] mb-1"
              >
                <span>Min AI Confidence</span>
                <span className="font-mono font-semibold text-[#785300]">{minConfidence}%</span>
              </label>
              <input
                id="pb-confidence"
                type="range"
                min={50}
                max={99}
                step={1}
                value={minConfidence}
                onChange={(e) => setMinConfidence(Number(e.target.value))}
                className="w-full accent-[#8C6200] mt-2"
              />
            </div>

            <div className="md:col-span-12">
              <label htmlFor="pb-desc" className="block text-xs font-medium text-[#3F382E] mb-1">
                Rule Rationale &amp; Scope Description
              </label>
              <input
                id="pb-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Optional: explain when this SOAR rule isolates endpoints or servers"
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
              />
            </div>
          </div>

          {/* Threat Categories Filter */}
          <fieldset className="space-y-2">
            <legend className="text-xs font-medium text-[#3F382E]">
              Threat Categories <span className="text-[#6B604C] font-normal">(leave unchecked to match all categories)</span>
            </legend>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {PLAYBOOK_THREAT_CATEGORIES.map((cat) => {
                const checked = selectedCategories.includes(cat);
                return (
                  <label
                    key={cat}
                    className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-xs cursor-pointer transition-colors ${
                      checked
                        ? 'bg-[#EFE3BE] border-[#996E00] text-[#634300] font-semibold'
                        : 'bg-[#FAF8F1] border-[#DDD2B6] text-[#3F382E] hover:border-[#996E00]/60'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCategory(cat)}
                      className="accent-[#8C6200]"
                    />
                    <span className="truncate">{cat}</span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          {/* Actions & Containment Policy */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3 border-t border-[#E6DDBE]">
            <fieldset className="space-y-2">
              <legend className="text-xs font-semibold text-[#1B1711] mb-1">
                Automated Response Actions
              </legend>
              <label className="flex items-center gap-2 text-xs text-[#1B1711] cursor-pointer">
                <input
                  type="checkbox"
                  checked={quarantineHost}
                  onChange={(e) => setQuarantineHost(e.target.checked)}
                  className="accent-[#8C6200]"
                />
                Instantly quarantine compromised host asset (network isolation)
              </label>
              <label className="flex items-center gap-2 text-xs text-[#1B1711] cursor-pointer">
                <input
                  type="checkbox"
                  checked={createP1Incident}
                  onChange={(e) => setCreateP1Incident(e.target.checked)}
                  className="accent-[#8C6200]"
                />
                Auto-open P1 Security Incident in Mitigating state
              </label>
              <label className="flex items-center gap-2 text-xs text-[#1B1711] cursor-pointer">
                <input
                  type="checkbox"
                  checked={blockThreat}
                  onChange={(e) => setBlockThreat(e.target.checked)}
                  className="accent-[#8C6200]"
                />
                Automatically mark source threat event as Blocked
              </label>
              <label className="flex items-center gap-2 text-xs text-[#1B1711] cursor-pointer">
                <input
                  type="checkbox"
                  checked={notifySoc}
                  onChange={(e) => setNotifySoc(e.target.checked)}
                  className="accent-[#8C6200]"
                />
                Dispatch Critical SOC alert notification
              </label>
            </fieldset>

            <fieldset className="space-y-2">
              <legend className="text-xs font-semibold text-[#1B1711] mb-1">
                Host Matching &amp; Telemetry Policy
              </legend>
              <label className="flex items-start gap-2 text-xs text-[#3F382E] cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoRegisterUnknownHost}
                  onChange={(e) => setAutoRegisterUnknownHost(e.target.checked)}
                  className="accent-[#8C6200] mt-0.5"
                />
                <span>
                  Auto-enroll &amp; quarantine unknown compromised target hosts not yet listed in Asset Management
                </span>
              </label>
              <label className="flex items-start gap-2 text-xs text-[#3F382E] cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeDemoEvents}
                  onChange={(e) => setIncludeDemoEvents(e.target.checked)}
                  className="accent-[#8C6200] mt-0.5"
                />
                <span>
                  Allow SOC drill / simulated telemetry (<span className="font-mono">DEMO</span>) to trigger this playbook
                </span>
              </label>
            </fieldset>
          </div>

          <div className="flex items-center gap-2.5 pt-2">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer"
            >
              Save &amp; Activate Rule
            </button>
            <button
              type="button"
              onClick={() => {
                resetForm();
                setShowBuilder(false);
              }}
              className="px-4 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#57534E] hover:text-[#1B1711] cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Playbook Validation Drill Bar */}
      {canModify && (
        <div className="xiphos-surface rounded-xl p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <h2 className="font-display text-sm font-bold text-[#1B1711] flex items-center gap-2">
              <Zap className="w-4 h-4 text-[#8C6200]" />
              Validate Automated Quarantine Response
            </h2>
            <p className="text-xs text-[#5C5344]">
              Submit a Critical AI threat classification (96% confidence) against a registered or custom host to verify instant playbook quarantine end-to-end.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 shrink-0">
            {onlineAssets.length > 0 ? (
              <select
                aria-label="Target host for critical AI test"
                value={testTargetHost}
                onChange={(e) => setTestTargetHost(e.target.value)}
                className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs font-mono text-[#1B1711] w-full sm:w-[250px]"
              >
                <option value="">Auto-select ({onlineAssets[0].name})</option>
                {onlineAssets.map((a) => (
                  <option key={a.id} value={a.name}>
                    {a.name} ({a.ipOrHost})
                  </option>
                ))}
              </select>
            ) : (
              <input
                type="text"
                aria-label="Target host for critical AI test"
                value={testTargetHost}
                onChange={(e) => setTestTargetHost(e.target.value)}
                placeholder="Target host (fin-filesrv-02.corp)"
                className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs font-mono text-[#1B1711] placeholder:text-[#8A7F6E] w-full sm:w-[255px] focus:outline-none focus:border-[#996E00]"
              />
            )}

            <button
              type="button"
              disabled={runningTest}
              onClick={handleRunCriticalTest}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-[#1B1610] text-white text-xs font-semibold hover:bg-[#2F2923] disabled:opacity-50 cursor-pointer whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-[#D69E14]" />
              {runningTest ? 'Evaluating Playbooks...' : 'Simulate Critical AI Classification'}
            </button>
          </div>
        </div>
      )}

      {/* Quick-Start Templates (Zero default data — activated only on user click) */}
      {canModify && playbookRules.length === 0 && (
        <section aria-label="Recommended SOC Playbook Templates" className="space-y-3">
          <div>
            <h2 className="font-display text-sm font-bold text-[#1B1711]">
              Recommended Containment Playbook Templates
            </h2>
            <p className="text-xs text-[#5C5344]">
              Your workspace starts with zero active rules. Activate a vetted template below or build a custom rule above.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {PLAYBOOK_PRESETS.map((preset) => (
              <div
                key={preset.id}
                className="xiphos-surface rounded-xl p-5 flex flex-col justify-between gap-4"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-[#785300] font-semibold">
                    <span>{preset.config.minSeverity.toUpperCase()}+</span>
                    <span>&ge; {preset.config.minConfidence}% AI CONF</span>
                  </div>
                  <h3 className="font-display text-sm font-bold text-[#1B1711]">{preset.label}</h3>
                  <p className="text-xs text-[#5C5344] leading-relaxed">{preset.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() => handleActivatePreset(preset.id)}
                  className="w-full py-2 px-3 rounded-lg bg-[#EFE3BE] border border-[#B8860B] text-[#634300] text-xs font-semibold hover:bg-[#8C6200] hover:text-[#FAF8F1] transition-colors cursor-pointer"
                >
                  Activate {preset.label}
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Active Playbook Rules Table */}
      <section aria-label="Configured SOC Playbook Rules" className="xiphos-surface rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E6DDBE] flex items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-sm font-bold text-[#1B1711]">
              Configured SOC Playbook Rules ({playbookRules.length})
            </h2>
            <p className="text-xs text-[#5C5344]">
              Evaluated in real time on every AI-classified threat across Live Monitor, AI Detection, Malware, Phishing, and Log Analyzer
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#DDD2B6] bg-[#FAF8F1] text-[11px] font-semibold text-[#5C5344]">
                <th className="py-3 px-4">Rule &amp; Scope</th>
                <th className="py-3 px-3">AI Trigger Criteria</th>
                <th className="py-3 px-3">Automated Actions</th>
                <th className="py-3 px-3">Executions</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-4 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F2ECDB]">
              {playbookRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-[#FAF8F1]">
                  <td className="py-3.5 px-4 max-w-[280px]">
                    <p className="font-semibold text-[#1B1711]">{rule.name}</p>
                    <p className="text-[11px] text-[#5C5344] mt-0.5 line-clamp-2">
                      {rule.description}
                    </p>
                    <p className="text-[11px] font-mono text-[#6B604C] mt-1">
                      {rule.autoRegisterUnknownHost ? 'Registered + Unknown Hosts' : 'Registered Assets Only'} ·{' '}
                      {rule.includeDemoEvents ? 'Live/Analyzed/Demo' : 'Live & Analyzed Only'}
                    </p>
                  </td>
                  <td className="py-3.5 px-3 whitespace-nowrap">
                    <p className="font-semibold text-[#B91C1C]">
                      {rule.minSeverity === 'Critical' ? 'Critical Only' : 'Critical & High'}
                    </p>
                    <p className="font-mono text-[11px] text-[#3F382E] mt-0.5">
                      AI Confidence &ge; {rule.minConfidence}%
                    </p>
                    <p className="text-[11px] text-[#6B604C] mt-0.5">
                      {rule.categories.length === 0 ? 'All Categories' : rule.categories.join(', ')}
                    </p>
                  </td>
                  <td className="py-3.5 px-3 text-[11px] text-[#3F382E] space-y-0.5">
                    {rule.actions.quarantineHost && (
                      <p className="font-semibold text-[#785300]">• Quarantine Compromised Host</p>
                    )}
                    {rule.actions.createP1Incident && <p>• Open P1 Incident</p>}
                    {rule.actions.blockThreat && <p>• Block Source Threat</p>}
                    {rule.actions.notifySoc && <p>• Dispatch SOC Alert</p>}
                  </td>
                  <td className="py-3.5 px-3 font-mono text-[#1B1711] whitespace-nowrap">
                    <p className="font-semibold">{rule.triggerCount}</p>
                    {rule.lastTriggeredAt && (
                      <p className="text-[11px] text-[#6B604C]">
                        {new Date(rule.lastTriggeredAt).toLocaleTimeString()}
                      </p>
                    )}
                  </td>
                  <td className="py-3.5 px-3 whitespace-nowrap font-mono text-[11px] font-semibold">
                    <span className={rule.enabled ? 'text-[#15803D]' : 'text-[#6B604C]'}>
                      {rule.enabled ? 'Active' : 'Paused'}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap">
                    {canModify && (
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => togglePlaybookRule(rule.id)}
                          aria-label={`${rule.enabled ? 'Pause' : 'Enable'} playbook ${rule.name}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-white border border-[#D8CBA8] text-[11px] font-semibold text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer"
                        >
                          {rule.enabled ? (
                            <>
                              <Pause className="w-3 h-3 text-[#C26B00]" />
                              Pause
                            </>
                          ) : (
                            <>
                              <Play className="w-3 h-3 text-[#15803D]" />
                              Enable
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => removePlaybookRule(rule.id)}
                          aria-label={`Delete playbook ${rule.name}`}
                          className="p-1.5 rounded-md text-[#6B604C] hover:text-[#B91C1C] hover:bg-red-50 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {playbookRules.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 px-4 text-center text-[#6B604C]">
                    No automated SOC playbook rules configured yet. Activate a template above or click New Playbook Rule.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Bottom Split: Quarantined Hosts + Automated Execution Audit Trail */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Quarantined Host Assets */}
        <section
          aria-label="Quarantined Host Assets"
          className="xl:col-span-5 xiphos-surface rounded-xl p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-sm font-bold text-[#1B1711] flex items-center gap-1.5">
                <ShieldOff className="w-4 h-4 text-[#B91C1C]" />
                Isolated / Quarantined Hosts ({quarantinedAssets.length})
              </h2>
              <p className="text-xs text-[#5C5344] mt-0.5">
                Hosts blocked from lateral network traffic pending forensic clearance
              </p>
            </div>
          </div>

          {quarantinedAssets.length === 0 ? (
            <div className="p-6 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-1">
              <ShieldCheck className="w-6 h-6 text-[#15803D] mx-auto" />
              <p className="text-xs font-semibold text-[#1B1711]">No Hosts Currently Quarantined</p>
              <p className="text-[11px] text-[#5C5344]">
                All monitored assets are online. Compromised hosts isolated by SOC playbooks appear here immediately.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {quarantinedAssets.map((asset) => (
                <div
                  key={asset.id}
                  className="p-3.5 rounded-lg bg-red-50/70 border border-red-200 space-y-2 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="font-bold text-[#1B1711] font-mono">{asset.name}</p>
                      <p className="text-[11px] text-[#5C5344] font-mono">
                        {asset.assetType} · {asset.ipOrHost}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] font-bold text-[#B91C1C]">
                      QUARANTINED
                    </span>
                  </div>
                  {asset.quarantineReason && (
                    <p className="text-[11px] text-red-900 leading-relaxed">
                      {asset.quarantineReason}
                    </p>
                  )}
                  <div className="flex items-center justify-between gap-2 pt-1 text-[11px] text-[#5C5344]">
                    <span className="font-mono">
                      Isolated {asset.quarantinedAt ? new Date(asset.quarantinedAt).toLocaleTimeString() : 'just now'}
                    </span>
                    {canModify && (
                      <button
                        type="button"
                        onClick={async () => {
                          await releaseAssetQuarantine(asset.id);
                          setFeedback({
                            type: 'ok',
                            msg: `Released host ${asset.name} from quarantine back to Online status.`,
                          });
                        }}
                        className="px-2.5 py-1 rounded bg-white border border-red-200 text-[#1B1711] font-semibold hover:border-[#15803D] hover:text-[#15803D] cursor-pointer"
                      >
                        Release Quarantine
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Execution Audit Log */}
        <section
          aria-label="Playbook Execution History"
          className="xl:col-span-7 xiphos-surface rounded-xl p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-sm font-bold text-[#1B1711]">
                Automated Playbook Execution Log ({playbookExecutions.length})
              </h2>
              <p className="text-xs text-[#5C5344] mt-0.5">
                Immutable chronological trail of AI-triggered containment actions
              </p>
            </div>
          </div>

          {playbookExecutions.length === 0 ? (
            <div className="p-8 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-1">
              <p className="text-xs font-semibold text-[#1B1711]">No Playbook Executions Recorded</p>
              <p className="text-[11px] text-[#5C5344]">
                When an active SOC playbook matches a Critical AI threat classification, its containment record is logged here immediately.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[420px] overflow-y-auto">
              {playbookExecutions.map((exec) => (
                <div
                  key={exec.id}
                  className="p-3.5 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-xs space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="font-semibold text-[#785300]">
                      {exec.ruleName} · {exec.aiModel} ({exec.aiConfidence}%)
                    </span>
                    <span className="text-[#6B604C]">
                      {new Date(exec.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="font-semibold text-[#1B1711]">{exec.threatTitle}</p>
                  <p className="text-[11px] text-[#3F382E]">
                    Target Host: <span className="font-mono font-semibold">{exec.targetHost}</span> · Outcome:{' '}
                    <span className="font-semibold text-[#15803D]">{exec.outcome}</span>
                  </p>
                  <p className="text-[11px] text-[#5C5344]">
                    Actions: {exec.actionsTaken.join(' · ')}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
