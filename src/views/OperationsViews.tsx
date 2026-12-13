import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  Bot,
  CheckCircle2,
  Plus,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import type {
  AssetType,
  IncidentPriority,
  IncidentStatus,
  Severity,
} from '../types/xiphos';

const INCIDENT_STATUSES: IncidentStatus[] = [
  'New',
  'Investigating',
  'Confirmed',
  'Mitigating',
  'Resolved',
  'False Positive',
];

// ==================== INCIDENT RESPONSE CENTER ====================
export const IncidentResponseView: React.FC = () => {
  const {
    user,
    incidents,
    createIncident,
    updateIncidentStatus,
    updateIncidentDetails,
    addIncidentNote,
    executeContainmentAction,
  } = useXiphos();

  const [selectedId, setSelectedId] = useState<string>(incidents[0]?.id ?? '');
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | 'All'>('All');
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('High');
  const [newPriority, setNewPriority] = useState<IncidentPriority>('P2');
  const [noteInput, setNoteInput] = useState('');
  const [containmentConfirm, setContainmentConfirm] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  const filtered = useMemo(
    () => incidents.filter((i) => statusFilter === 'All' || i.status === statusFilter),
    [incidents, statusFilter]
  );

  const active = incidents.find((i) => i.id === selectedId) ?? filtered[0] ?? null;
  const canModify = user?.role === 'Administrator' || user?.role === 'Security Analyst';

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim() || !newDesc.trim()) return;
    const created = await createIncident({
      title: newTitle.trim(),
      description: newDesc.trim(),
      severity: newSeverity,
      priority: newPriority,
      assignee: user?.email ?? 'soc-analyst@xiphos.local',
      dataState: 'ANALYZED',
    });
    setSelectedId(created.id);
    setNewTitle('');
    setNewDesc('');
    setShowCreate(false);
    setFeedback({ type: 'ok', msg: `Incident ${created.id} created and logged.` });
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!active || !noteInput.trim()) return;
    await addIncidentNote(active.id, noteInput);
    setNoteInput('');
  };

  const handleContainment = async (action: string) => {
    if (!active) return;
    try {
      await executeContainmentAction(active.id, action);
      setContainmentConfirm(null);
      setFeedback({ type: 'ok', msg: `Containment action recorded in audit log: ${action}` });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Containment denied.' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Incident Response Center</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Track incident lifecycle, assign analysts, document forensic notes, and execute audited defensive containment
          </p>
        </div>
        {canModify && (
          <button
            type="button"
            onClick={() => setShowCreate((s) => !s)}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Create Incident
          </button>
        )}
      </div>

      {feedback && (
        <div
          className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-800'
          }`}
        >
          {feedback.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
          ) : (
            <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
          )}
          {feedback.msg}
        </div>
      )}

      {showCreate && (
        <form onSubmit={handleCreate} className="xiphos-surface rounded-xl p-5 space-y-4">
          <h2 className="font-display text-sm font-bold text-[#1B1711]">Open New Security Incident</h2>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-6">
              <label htmlFor="inc-title" className="block text-xs font-medium text-[#3F382E] mb-1">
                Incident Title
              </label>
              <input
                id="inc-title"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Unauthorized Admin Session on prod-api-02"
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
              />
            </div>
            <div className="md:col-span-3">
              <label htmlFor="inc-sev" className="block text-xs font-medium text-[#3F382E] mb-1">
                Severity
              </label>
              <select
                id="inc-sev"
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value as Severity)}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711]"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
            <div className="md:col-span-3">
              <label htmlFor="inc-prio" className="block text-xs font-medium text-[#3F382E] mb-1">
                Priority
              </label>
              <select
                id="inc-prio"
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value as IncidentPriority)}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711]"
              >
                <option value="P1">P1 — Immediate</option>
                <option value="P2">P2 — High</option>
                <option value="P3">P3 — Standard</option>
                <option value="P4">P4 — Low</option>
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="inc-desc" className="block text-xs font-medium text-[#3F382E] mb-1">
              Initial Scope &amp; Evidence
            </label>
            <textarea
              id="inc-desc"
              required
              rows={3}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg p-3 text-sm text-[#1B1711] focus:outline-none focus:border-[#996E00]"
            />
          </div>
          <div className="flex items-center gap-2">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer"
            >
              Save Incident
            </button>
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="px-4 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#57534E] hover:text-[#1B1711] cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Status Filter */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-white border border-[#DDD2B6] rounded-lg w-fit">
        {(['All', ...INCIDENT_STATUSES] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer whitespace-nowrap ${
              statusFilter === st ? 'bg-[#EFE3BE] text-[#634300]' : 'text-[#5C5344] hover:text-[#1B1711]'
            }`}
          >
            {st}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-5 space-y-2.5">
          {filtered.map((inc) => (
            <button
              key={inc.id}
              type="button"
              onClick={() => setSelectedId(inc.id)}
              className={`w-full text-left p-4 rounded-xl border transition-colors cursor-pointer ${
                active?.id === inc.id
                  ? 'bg-[#F5ECD2] border-[#996E00]'
                  : 'xiphos-surface hover:border-[#996E00]/60'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-xs font-mono">
                <span className="text-[#5C5344]">
                  {inc.id} · {inc.priority} · {inc.dataState}
                </span>
                <span
                  className={
                    inc.severity === 'Critical'
                      ? 'text-[#B91C1C] font-semibold'
                      : inc.severity === 'High'
                        ? 'text-[#C26B00] font-semibold'
                        : 'text-[#785300] font-semibold'
                  }
                >
                  {inc.status}
                </span>
              </div>
              <p className="text-sm font-bold text-[#1B1711] mt-1.5">{inc.title}</p>
              <p className="text-xs text-[#5C5344] mt-1 line-clamp-2">{inc.description}</p>
              <p className="text-[11px] text-[#6B604C] mt-2 font-mono">
                Assignee: {inc.assignee} · Updated {new Date(inc.updatedAt).toLocaleTimeString()}
              </p>
            </button>
          ))}
          {filtered.length === 0 && (
            <div className="xiphos-surface rounded-xl p-8 text-center space-y-1">
              <p className="text-sm font-semibold text-[#1B1711]">No security incidents recorded</p>
              <p className="text-xs text-[#5C5344]">
                {statusFilter === 'All'
                  ? 'Create a new incident above or escalate a threat from Live Monitor.'
                  : `No incidents currently match status "${statusFilter}".`}
              </p>
            </div>
          )}
        </div>

        {/* Incident Workbench */}
        <div className="xl:col-span-7 xiphos-surface rounded-xl p-6 space-y-5">
          {!active ? (
            <div className="py-10 text-center space-y-1">
              <p className="text-sm font-semibold text-[#1B1711]">No Incident Selected</p>
              <p className="text-xs text-[#5C5344]">
                Create or select an incident to coordinate containment, assignees, and forensic notes.
              </p>
            </div>
          ) : (
            <>
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-[#5C5344]">
                  <span>
                    {active.id} · {active.priority} · {active.severity} · {active.dataState}
                  </span>
                  <span>Created {new Date(active.createdAt).toLocaleString()}</span>
                </div>
                <h2 className="font-display text-xl font-bold text-[#1B1711]">{active.title}</h2>
                <p className="text-xs text-[#3F382E] leading-relaxed">{active.description}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 py-4 border-y border-[#E6DDBE]">
                <div>
                  <label htmlFor="detail-status" className="block text-[11px] font-medium text-[#5C5344] mb-1">
                    Lifecycle Status
                  </label>
                  <select
                    id="detail-status"
                    disabled={!canModify}
                    value={active.status}
                    onChange={(e) => updateIncidentStatus(active.id, e.target.value as IncidentStatus)}
                    className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-2 text-xs text-[#1B1711] disabled:opacity-60"
                  >
                    {INCIDENT_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="detail-prio" className="block text-[11px] font-medium text-[#5C5344] mb-1">
                    Priority
                  </label>
                  <select
                    id="detail-prio"
                    disabled={!canModify}
                    value={active.priority}
                    onChange={(e) =>
                      updateIncidentDetails(active.id, { priority: e.target.value as IncidentPriority })
                    }
                    className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-2 text-xs text-[#1B1711] disabled:opacity-60"
                  >
                    {(['P1', 'P2', 'P3', 'P4'] as const).map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="detail-assignee" className="block text-[11px] font-medium text-[#5C5344] mb-1">
                    Assigned Analyst
                  </label>
                  <input
                    id="detail-assignee"
                    disabled={!canModify}
                    value={active.assignee}
                    onChange={(e) => updateIncidentDetails(active.id, { assignee: e.target.value })}
                    className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-2 text-xs text-[#1B1711] disabled:opacity-60"
                  />
                </div>
              </div>

              {/* Recommended Actions & Admin Containment */}
              <div className="space-y-3 text-xs">
                <h3 className="font-semibold text-[#1B1711]">Recommended Defensive Response</h3>
                <ul className="list-disc pl-4 space-y-1 text-[#15803D]">
                  {active.recommendedActions.map((act, idx) => (
                    <li key={idx}>{act}</li>
                  ))}
                </ul>

                <div className="pt-3 border-t border-[#E6DDBE] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#1B1711] flex items-center gap-1.5">
                      <ShieldAlert className="w-4 h-4 text-[#C26B00]" />
                      Authorized Containment Actions (Administrator Only)
                    </span>
                    {active.containmentStatus && (
                      <span className="font-mono text-[11px] font-semibold text-[#15803D]">{active.containmentStatus}</span>
                    )}
                  </div>
                  {containmentConfirm ? (
                    <div className="p-3 rounded-lg bg-red-50 border border-red-200 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-red-900">
                        Confirm audited execution of: <strong>{containmentConfirm}</strong>?
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleContainment(containmentConfirm)}
                          className="px-3 py-1.5 rounded bg-[#B91C1C] text-white font-semibold cursor-pointer"
                        >
                          Confirm &amp; Audit
                        </button>
                        <button
                          type="button"
                          onClick={() => setContainmentConfirm(null)}
                          className="px-3 py-1.5 rounded bg-white border border-[#D8CBA8] text-[#1B1711] cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {[
                        'Isolate Host Network Segment',
                        'Block Source IP at Perimeter Firewall',
                        'Revoke Compromised Active Sessions',
                      ].map((action) => (
                        <button
                          key={action}
                          type="button"
                          disabled={user?.role !== 'Administrator'}
                          onClick={() => setContainmentConfirm(action)}
                          className="px-3 py-1.5 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-[#1B1711] font-medium hover:border-[#DC2626] hover:bg-red-50 disabled:opacity-45 cursor-pointer"
                        >
                          {action}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Investigation Notes */}
              <div className="space-y-3 pt-3 border-t border-[#E6DDBE]">
                <h3 className="font-display text-sm font-bold text-[#1B1711]">
                  Investigation Notes ({active.notes.length})
                </h3>
                <div className="space-y-2 max-h-[200px] overflow-y-auto">
                  {active.notes.length === 0 ? (
                    <p className="text-xs text-[#6B604C]">No investigation notes recorded yet.</p>
                  ) : (
                    active.notes.map((n) => (
                      <div key={n.id} className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-xs">
                        <div className="flex items-center justify-between text-[11px] font-mono text-[#6B604C]">
                          <span>{n.author}</span>
                          <span>{new Date(n.timestamp).toLocaleString()}</span>
                        </div>
                        <p className="text-[#1B1711] mt-1">{n.content}</p>
                      </div>
                    ))
                  )}
                </div>

                {canModify && (
                  <form onSubmit={handleAddNote} className="flex gap-2">
                    <input
                      type="text"
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Add forensic finding, IOC pivot, or remediation note..."
                      aria-label="Add investigation note"
                      className="flex-1 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                    />
                    <button
                      type="submit"
                      className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer whitespace-nowrap"
                    >
                      Add Note
                    </button>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

// ==================== THREAT HUNTING MODULE ====================
export const ThreatHuntingView: React.FC = () => {
  const { threats, networkFlows, auditLogs } = useXiphos();
  const [queryText, setQueryText] = useState('');
  const [minSev, setMinSev] = useState<'All' | 'Critical' | 'High'>('All');

  const results = useMemo(() => {
    const q = queryText.trim().toLowerCase();
    const matchedThreats = threats.filter((t) => {
      if (minSev !== 'All' && t.severity !== minSev) return false;
      if (!q) return true;
      return (
        t.title.toLowerCase().includes(q) ||
        t.sourceIp.toLowerCase().includes(q) ||
        t.targetAsset.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q) ||
        t.evidenceSummary.toLowerCase().includes(q)
      );
    });
    const matchedFlows = networkFlows.filter((f) => {
      if (minSev !== 'All' && f.severity !== minSev) return false;
      if (!q) return true;
      return (
        f.sourceIp.toLowerCase().includes(q) ||
        f.destIp.toLowerCase().includes(q) ||
        String(f.destPort).includes(q) ||
        f.protocol.toLowerCase().includes(q) ||
        (f.reason ?? '').toLowerCase().includes(q)
      );
    });
    const matchedAudits = auditLogs.filter((a) => {
      if (!q) return false;
      return (
        a.action.toLowerCase().includes(q) ||
        a.target.toLowerCase().includes(q) ||
        a.details.toLowerCase().includes(q)
      );
    });
    return { matchedThreats, matchedFlows, matchedAudits };
  }, [threats, networkFlows, auditLogs, queryText, minSev]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-[#1B1711]">Threat Hunting Workbench</h1>
        <p className="text-sm text-[#5C5344] mt-0.5">
          Correlate indicators across threats, network flows, and audit telemetry using rapid IOC pivoting
        </p>
      </div>

      <div className="xiphos-surface rounded-xl p-5 space-y-3">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#8A7F6E] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              aria-label="Threat hunting query"
              placeholder="Hunt by IP, port, asset hostname, MITRE keyword, or category..."
              className="w-full pl-9 pr-3 py-2.5 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg font-mono text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
          </div>
          <select
            aria-label="Minimum severity"
            value={minSev}
            onChange={(e) => setMinSev(e.target.value as 'All' | 'Critical' | 'High')}
            className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711]"
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical Only</option>
            <option value="High">High Only</option>
          </select>
          {queryText && (
            <button
              type="button"
              onClick={() => setQueryText('')}
              className="px-3 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#57534E] hover:text-[#1B1711] cursor-pointer"
            >
              Clear
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="xiphos-surface rounded-xl p-5 space-y-3">
          <h2 className="font-display text-sm font-bold text-[#1B1711]">
            Correlated Threats ({results.matchedThreats.length})
          </h2>
          <div className="space-y-2.5 max-h-[380px] overflow-y-auto">
            {results.matchedThreats.map((t) => (
              <div key={t.id} className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-xs space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#785300] font-semibold">{t.id} · {t.dataState}</span>
                  <span className={t.severity === 'Critical' ? 'text-[#B91C1C] font-semibold' : 'text-[#C26B00] font-semibold'}>
                    {t.severity}
                  </span>
                </div>
                <p className="text-[#1B1711] font-semibold">{t.title}</p>
                <p className="text-[#5C5344] font-mono text-[11px]">
                  {t.sourceIp} → {t.targetAsset}
                </p>
              </div>
            ))}
            {results.matchedThreats.length === 0 && (
              <p className="text-xs text-[#6B604C] py-6 text-center">No matching threat detections recorded.</p>
            )}
          </div>
        </div>

        <div className="xiphos-surface rounded-xl p-5 space-y-3">
          <h2 className="font-display text-sm font-bold text-[#1B1711]">
            Correlated Network Flows ({results.matchedFlows.length})
          </h2>
          <div className="space-y-2.5 max-h-[380px] overflow-y-auto">
            {results.matchedFlows.map((f) => (
              <div key={f.id} className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-xs space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#1B1711] font-medium">
                    {f.sourceIp} → {f.destIp}:{f.destPort} ({f.protocol})
                  </span>
                  <span className={f.suspicious ? 'text-[#B91C1C] font-semibold' : 'text-[#15803D] font-semibold'}>
                    {f.suspicious ? f.severity : 'Normal'}
                  </span>
                </div>
                <p className="text-[#5C5344]">{f.reason || 'Baseline flow telemetry'}</p>
              </div>
            ))}
            {results.matchedFlows.length === 0 && (
              <p className="text-xs text-[#6B604C] py-6 text-center">No matching network flows recorded.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

// ==================== ASSET MANAGEMENT MODULE ====================
export const AssetManagementView: React.FC = () => {
  const {
    user,
    assets,
    addAsset,
    removeAsset,
    quarantineAsset,
    releaseAssetQuarantine,
    setActiveNav,
  } = useXiphos();
  const [name, setName] = useState('');
  const [assetType, setAssetType] = useState<AssetType>('Server');
  const [ipOrHost, setIpOrHost] = useState('');
  const [osOrStack, setOsOrStack] = useState('');
  const [criticality, setCriticality] = useState<Severity>('High');
  const [authorized, setAuthorized] = useState(true);
  const [containmentFilter, setContainmentFilter] = useState<'All' | 'Online' | 'Quarantined'>('All');
  const [statusFeedback, setStatusFeedback] = useState<string | null>(null);

  const canModify = user?.role === 'Administrator' || user?.role === 'Security Analyst';

  const quarantinedCount = useMemo(
    () => assets.filter((a) => a.quarantineStatus === 'Quarantined').length,
    [assets]
  );

  const filteredAssets = useMemo(() => {
    return assets.filter((a) => {
      const isQuarantined = a.quarantineStatus === 'Quarantined';
      if (containmentFilter === 'Quarantined') return isQuarantined;
      if (containmentFilter === 'Online') return !isQuarantined;
      return true;
    });
  }, [assets, containmentFilter]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !ipOrHost.trim()) return;
    await addAsset({
      name: name.trim(),
      assetType,
      ipOrHost: ipOrHost.trim(),
      osOrStack: osOrStack.trim() || 'Linux / Standard Stack',
      criticality,
      authorized,
      openVulnerabilities: 0,
    });
    setName('');
    setIpOrHost('');
    setOsOrStack('');
    setStatusFeedback('Registered authorized host asset.');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Authorized Asset Management</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Maintain inventory of authorized servers, computers, applications, network devices, and automated host quarantine states
          </p>
        </div>
        <button
          type="button"
          onClick={() => setActiveNav('playbooks')}
          className="px-3.5 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-semibold text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer whitespace-nowrap shrink-0"
        >
          Configure Auto-Quarantine Playbooks →
        </button>
      </div>

      {quarantinedCount > 0 && (
        <div className="p-4 rounded-xl bg-red-50 border border-red-200 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-start gap-2.5 text-red-900">
            <ShieldOff className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
            <div>
              <p className="font-bold">
                {quarantinedCount} Compromised Host {quarantinedCount === 1 ? 'Asset' : 'Assets'} Currently Quarantined
              </p>
              <p className="text-[11px] text-red-800 mt-0.5">
                Network traffic is isolated pending forensic verification. Release hosts individually once remediation is complete.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setContainmentFilter('Quarantined')}
            className="px-3 py-1.5 rounded-lg bg-[#B91C1C] text-white font-semibold hover:bg-red-700 cursor-pointer whitespace-nowrap"
          >
            Show Quarantined ({quarantinedCount})
          </button>
        </div>
      )}

      {statusFeedback && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
          {statusFeedback}
        </div>
      )}

      {canModify && (
        <form onSubmit={handleSubmit} className="xiphos-surface rounded-xl p-5 space-y-4">
          <h2 className="font-display text-sm font-bold text-[#1B1711]">Register Authorized Asset</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Hostname / Asset Name"
              aria-label="Asset Name"
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
            <select
              value={assetType}
              onChange={(e) => setAssetType(e.target.value as AssetType)}
              aria-label="Asset Type"
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711]"
            >
              {(['Server', 'Computer', 'Application', 'Network Device', 'Domain'] as const).map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <input
              required
              value={ipOrHost}
              onChange={(e) => setIpOrHost(e.target.value)}
              placeholder="IP Address or Domain"
              aria-label="IP or Hostname"
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 font-mono text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
            <input
              value={osOrStack}
              onChange={(e) => setOsOrStack(e.target.value)}
              placeholder="OS / Software Stack"
              aria-label="OS or Stack"
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
            <select
              value={criticality}
              onChange={(e) => setCriticality(e.target.value as Severity)}
              aria-label="Asset Criticality"
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711]"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-[#3F382E] cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="accent-[#8C6200]"
              />
              I confirm organizational authorization to monitor and scan this asset
            </label>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] cursor-pointer"
            >
              Add Asset
            </button>
          </div>
        </form>
      )}

      {/* Containment Status Filter */}
      <div className="flex items-center gap-1 p-1 bg-white border border-[#DDD2B6] rounded-lg w-fit">
        {(['All', 'Online', 'Quarantined'] as const).map((status) => (
          <button
            key={status}
            type="button"
            onClick={() => setContainmentFilter(status)}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer whitespace-nowrap ${
              containmentFilter === status
                ? status === 'Quarantined'
                  ? 'bg-red-100 text-[#B91C1C]'
                  : 'bg-[#EFE3BE] text-[#634300]'
                : 'text-[#5C5344] hover:text-[#1B1711]'
            }`}
          >
            {status}
            {status === 'Quarantined' ? ` (${quarantinedCount})` : ''}
          </button>
        ))}
      </div>

      <div className="xiphos-surface rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#DDD2B6] bg-[#FAF8F1] text-[11px] font-semibold text-[#5C5344]">
                <th className="py-3 px-4">Asset</th>
                <th className="py-3 px-3">Type</th>
                <th className="py-3 px-3">IP / Host</th>
                <th className="py-3 px-3">Criticality</th>
                <th className="py-3 px-3">Containment State</th>
                <th className="py-3 px-3">Authorization</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F2ECDB]">
              {filteredAssets.map((a) => {
                const isQuarantined = a.quarantineStatus === 'Quarantined';
                return (
                  <tr key={a.id} className={isQuarantined ? 'bg-red-50/40 hover:bg-red-50/70' : 'hover:bg-[#FAF8F1]'}>
                    <td className="py-3 px-4">
                      <p className="font-semibold text-[#1B1711]">{a.name}</p>
                      <p className="text-[11px] text-[#5C5344]">{a.osOrStack}</p>
                    </td>
                    <td className="py-3 px-3 text-[#3F382E] whitespace-nowrap">{a.assetType}</td>
                    <td className="py-3 px-3 font-mono text-[#3F382E] whitespace-nowrap">{a.ipOrHost}</td>
                    <td className="py-3 px-3 font-semibold whitespace-nowrap">
                      <span
                        className={
                          a.criticality === 'Critical'
                            ? 'text-[#B91C1C]'
                            : a.criticality === 'High'
                              ? 'text-[#C26B00]'
                              : 'text-[#785300]'
                        }
                      >
                        {a.criticality}
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      {isQuarantined ? (
                        <div className="space-y-0.5">
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold text-[#B91C1C]">
                            <ShieldOff className="w-3.5 h-3.5" />
                            Quarantined
                          </span>
                          {a.quarantinedByRuleName && (
                            <p className="text-[11px] text-red-800 max-w-[230px] truncate" title={a.quarantineReason}>
                              {a.quarantinedByRuleName}
                            </p>
                          )}
                        </div>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#15803D]">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Online
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] font-semibold whitespace-nowrap">
                      <span className={a.authorized ? 'text-[#15803D]' : 'text-[#C26B00]'}>
                        {a.authorized ? 'Authorized' : 'Auto-Isolated'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      {canModify && (
                        <div className="inline-flex items-center gap-1.5">
                          {isQuarantined ? (
                            <button
                              type="button"
                              onClick={async () => {
                                await releaseAssetQuarantine(a.id);
                                setStatusFeedback(`Released host ${a.name} from quarantine.`);
                              }}
                              aria-label={`Release quarantine for ${a.name}`}
                              className="px-2.5 py-1 rounded-md bg-white border border-emerald-300 text-[11px] font-semibold text-[#15803D] hover:bg-emerald-50 cursor-pointer"
                            >
                              Release Quarantine
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={async () => {
                                await quarantineAsset(a.id, 'Manual SOC host containment initiated from Asset Management.');
                                setStatusFeedback(`Host ${a.name} placed into network quarantine.`);
                              }}
                              aria-label={`Quarantine host ${a.name}`}
                              className="px-2.5 py-1 rounded-md bg-white border border-red-200 text-[11px] font-semibold text-[#B91C1C] hover:bg-red-50 cursor-pointer"
                            >
                              Quarantine
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => removeAsset(a.id)}
                            aria-label={`Remove asset ${a.name}`}
                            className="text-[#6B604C] hover:text-[#B91C1C] cursor-pointer p-1"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredAssets.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-[#6B604C]">
                    {containmentFilter === 'All'
                      ? 'No authorized assets registered yet. Add your first server, endpoint, application, or domain above.'
                      : `No host assets currently match "${containmentFilter}" status.`}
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

// ==================== AI SECURITY ASSISTANT (XIPHOS INTELLIGENCE) ====================
export const AIAssistantView: React.FC = () => {
  const { user, healthScore, threats, incidents } = useXiphos();
  const [messages, setMessages] = useState<Array<{ role: 'user' | 'assistant'; content: string; timestamp: string }>>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const sendMessage = async (text = input) => {
    const trimmed = text.trim();
    if (!trimmed || busy) return;

    const userMsg = { role: 'user' as const, content: trimmed, timestamp: new Date().toISOString() };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setBusy(true);
    setError(null);

    try {
      const resp = await fetch('/api/ai/assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          history: messages.slice(-8).map((m) => ({ role: m.role, content: m.content })),
          socContext: {
            healthScore: healthScore.score,
            activeThreatsCount: threats.filter((t) => t.status === 'Active' || t.status === 'Investigating').length,
            openIncidentsCount: incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length,
            topThreats: threats.slice(0, 6).map((t) => `[${t.severity}/${t.dataState}] ${t.title} (${t.sourceIp} -> ${t.targetAsset})`),
            topIncidents: incidents.slice(0, 5).map((i) => `[${i.priority}/${i.status}] ${i.title}`),
            userRole: user?.role ?? 'Security Analyst',
          },
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Assistant request failed.');
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: data.reply, timestamp: data.timestamp || new Date().toISOString() },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach XIPHOS Intelligence.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5 flex flex-col h-[calc(100vh-148px)] min-h-[540px]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">XIPHOS Intelligence</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Context-aware defensive AI security analyst powered by server-side Gemini · Never fabricates scan telemetry
          </p>
        </div>
        <span className="font-mono text-xs font-semibold text-[#785300]">
          Context: Health {healthScore.score}/100 · {threats.length} threats · {incidents.length} incidents
        </span>
      </div>

      {/* Conversation Thread */}
      <div className="flex-1 xiphos-surface rounded-xl p-5 overflow-y-auto space-y-4">
        {messages.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-2">
            <Bot className="w-8 h-8 text-[#8C6200]" />
            <p className="text-sm font-bold text-[#1B1711]">Ready for Defensive Security Analysis</p>
            <p className="text-xs text-[#5C5344] max-w-md">
              Ask XIPHOS Intelligence to analyze an incident, explain a CVE, review server hardening priorities, or evaluate suspicious indicators based on your live workspace posture.
            </p>
          </div>
        ) : (
          messages.map((m, idx) => (
            <div
              key={idx}
              className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              <div
                className={`max-w-3xl rounded-xl p-4 text-xs leading-relaxed ${
                  m.role === 'user'
                    ? 'bg-[#EFE3BE] border border-[#B8860B] text-[#1B1711]'
                    : 'bg-[#FAF8F1] border border-[#DDD2B6] text-[#1B1711]'
                }`}
              >
                <div className="flex items-center justify-between gap-4 mb-1.5 text-[11px] font-mono text-[#5C5344]">
                  <span className="inline-flex items-center gap-1.5 font-semibold">
                    {m.role === 'assistant' && <Bot className="w-3.5 h-3.5 text-[#785300]" />}
                    {m.role === 'assistant' ? 'XIPHOS Intelligence (AI Analysis)' : user?.displayName || 'Analyst'}
                  </span>
                  <span>{new Date(m.timestamp).toLocaleTimeString()}</span>
                </div>
                <div className="whitespace-pre-wrap">{m.content}</div>
              </div>
            </div>
          ))
        )}
        {busy && (
          <div className="text-xs font-mono font-semibold text-[#785300]">XIPHOS Intelligence is analyzing workspace context...</div>
        )}
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
          {error}
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage();
        }}
        className="flex gap-3"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask XIPHOS Intelligence about an incident, CVE, suspicious IP, log pattern, or hardening step..."
          aria-label="Ask XIPHOS Intelligence"
          className="flex-1 bg-white border border-[#D8CBA8] rounded-xl px-4 py-3 text-sm text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
        />
        <button
          type="submit"
          disabled={busy || !input.trim()}
          className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-50 cursor-pointer whitespace-nowrap shrink-0"
        >
          <Send className="w-4 h-4" />
          Send
        </button>
      </form>
    </div>
  );
};
