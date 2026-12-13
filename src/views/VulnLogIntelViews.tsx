import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Search,
  Sparkles,
  Upload,
} from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import { sanitizeExternalUrl } from '../engine/securityGuards';
import type { LogAnalysisResult, Severity } from '../types/xiphos';

// ==================== VULNERABILITY SCANNER MODULE ====================
export const VulnerabilityScannerView: React.FC = () => {
  const { assets, vulnerabilities, setVulnerabilities, recordAudit } = useXiphos();
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedAssetId, setSelectedAssetId] = useState<string>(assets[0]?.id ?? '');
  const [sevFilter, setSevFilter] = useState<Severity | 'All'>('All');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectedAsset = assets.find((a) => a.id === selectedAssetId);

  const queryLiveNvd = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!searchQuery.trim()) {
      setError('Enter a software keyword or CVE identifier (e.g. OpenSSH, nginx, CVE-2024-6387).');
      return;
    }
    if (selectedAsset && !selectedAsset.authorized) {
      setError('Scanning is restricted to explicitly authorized assets.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch(`/api/intel/cve?q=${encodeURIComponent(searchQuery.trim())}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'NVD lookup failed.');
      if (data.vulnerabilities?.length) {
        const tagged = data.vulnerabilities.map((v: (typeof vulnerabilities)[number]) => ({
          ...v,
          assetName: selectedAsset?.name || v.affectedSoftware,
        }));
        setVulnerabilities((prev) => {
          const existingIds = new Set(tagged.map((x: { cveId: string }) => x.cveId));
          return [...tagged, ...prev.filter((p) => !existingIds.has(p.cveId))];
        });
        setNotice(`Retrieved ${data.count} live CVE records from ${data.source} (${new Date(data.lastUpdated).toLocaleTimeString()}).`);
        await recordAudit('NVD_CVE_SCAN', searchQuery.trim(), 'Success', `Retrieved ${data.count} live CVEs.`);
      } else {
        setNotice(`No NVD CVE entries matched "${searchQuery.trim()}".`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach NVD API 2.0.');
    } finally {
      setBusy(false);
    }
  };

  const syncCisaKev = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch('/api/intel/kev');
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'CISA KEV feed unreachable.');
      setVulnerabilities((prev) => {
        const newIds = new Set(data.vulnerabilities.map((x: { cveId: string }) => x.cveId));
        return [...data.vulnerabilities, ...prev.filter((p) => !newIds.has(p.cveId))];
      });
      setNotice(`Synchronized ${data.count} LIVE vulnerabilities from ${data.source}.`);
      await recordAudit('CISA_KEV_SYNC', 'CISA KEV Catalog', 'Success', `Synced ${data.count} active KEVs.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to sync CISA KEV catalog.');
    } finally {
      setBusy(false);
    }
  };

  const filtered = useMemo(() => {
    return vulnerabilities.filter((v) => sevFilter === 'All' || v.severity === sevFilter);
  }, [vulnerabilities, sevFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Vulnerability Scanner &amp; CVE Intelligence</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Correlate authorized software inventory against live NIST NVD API 2.0 and CISA KEV feeds
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={syncCisaKev}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          Sync Live CISA KEV Catalog
        </button>
      </div>

      {/* Authorized Asset + Live NVD Search */}
      <form onSubmit={queryLiveNvd} className="xiphos-surface rounded-xl p-5 grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
        <div className="lg:col-span-4">
          <label htmlFor="vuln-asset" className="block text-xs font-medium text-[#3F382E] mb-1.5">
            Authorized Target Asset
          </label>
          <select
            id="vuln-asset"
            value={selectedAssetId}
            onChange={(e) => {
              setSelectedAssetId(e.target.value);
              const found = assets.find((a) => a.id === e.target.value);
              if (found) setSearchQuery(found.osOrStack.split('/')[0].trim());
            }}
            className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711]"
          >
            {assets.length === 0 ? (
              <option value="">General Software Lookup (No assets registered)</option>
            ) : (
              <>
                <option value="">General Software Lookup</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.osOrStack}) {a.authorized ? '— Authorized' : '— Pending Auth'}
                  </option>
                ))}
              </>
            )}
          </select>
        </div>

        <div className="lg:col-span-5">
          <label htmlFor="vuln-query" className="block text-xs font-medium text-[#3F382E] mb-1.5">
            Software Keyword or Exact CVE ID (NIST NVD API 2.0)
          </label>
          <div className="relative">
            <Search className="w-4 h-4 text-[#8A7F6E] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              id="vuln-query"
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="e.g. OpenSSH, PostgreSQL, nginx, CVE-2024-6387"
              className="w-full pl-9 pr-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-sm text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
            />
          </div>
        </div>

        <div className="lg:col-span-3">
          <button
            type="submit"
            disabled={busy}
            className="w-full px-4 py-2 rounded-lg bg-[#EFE3BE] border border-[#996E00] text-[#634300] text-xs font-semibold hover:bg-[#FDE68A] disabled:opacity-60 cursor-pointer"
          >
            {busy ? 'Querying NVD...' : 'Scan Live NVD Database'}
          </button>
        </div>
      </form>

      {error && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
          {notice}
        </div>
      )}

      {/* Filter & CVE Table */}
      <div className="xiphos-surface rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-base font-bold text-[#1B1711]">
            Prioritized Vulnerability Inventory ({filtered.length})
          </h2>
          <div className="flex items-center gap-1 p-1 bg-[#FAF8F1] border border-[#DDD2B6] rounded-lg">
            {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setSevFilter(s)}
                className={`px-3 py-1 rounded-md text-xs font-semibold cursor-pointer ${
                  sevFilter === s ? 'bg-[#EFE3BE] text-[#634300]' : 'text-[#5C5344] hover:text-[#1B1711]'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-3">
          {filtered.length === 0 ? (
            <div className="p-8 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-1.5">
              <p className="text-sm font-semibold text-[#1B1711]">No vulnerabilities in inventory yet</p>
              <p className="text-xs text-[#5C5344]">
                Search a software product in NIST NVD above or click <strong className="text-[#1B1711]">Sync Live CISA KEV Catalog</strong> to pull active CVE records.
              </p>
            </div>
          ) : (
            filtered.map((v) => (
              <div key={v.id} className="p-4 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono font-bold text-[#785300]">{v.cveId}</span>
                    <span className="text-[#C7BA9C]">·</span>
                    <span
                      className={`font-semibold ${
                        v.severity === 'Critical'
                          ? 'text-[#B91C1C]'
                          : v.severity === 'High'
                            ? 'text-[#C26B00]'
                            : 'text-[#785300]'
                      }`}
                    >
                      {v.severity} (CVSS {v.cvssScore.toFixed(1)})
                    </span>
                    {v.kevListed && (
                      <>
                        <span className="text-[#C7BA9C]">·</span>
                        <span className="text-[#B91C1C] font-mono font-semibold">CISA KEV Exploited</span>
                      </>
                    )}
                    <span className="text-[#C7BA9C]">·</span>
                    <span className="font-mono text-[11px] text-[#5C5344]">{v.dataState}</span>
                  </div>
                  <span className="font-mono text-[11px] text-[#6B604C]">
                    {v.source} · Published {v.publishedDate}
                  </span>
                </div>

                <p className="text-xs text-[#1B1711] leading-relaxed">{v.description}</p>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#DDD2B6] text-xs">
                  <div>
                    <span className="text-[#6B604C]">Affected: </span>
                    <span className="text-[#1B1711] font-semibold">{v.affectedSoftware}</span>
                    {v.assetName && <span className="text-[#5C5344]"> ({v.assetName})</span>}
                    <p className="text-[#15803D] mt-1 font-medium">Remediation: {v.remediation}</p>
                  </div>
                  {(() => {
                    const safeRef = sanitizeExternalUrl(v.references[0]);
                    return safeRef ? (
                      <a
                        href={safeRef}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-semibold text-[#7A5400] hover:underline shrink-0"
                      >
                        Reference <ExternalLink className="w-3 h-3" />
                      </a>
                    ) : null;
                  })()}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};

// ==================== SECURITY LOG ANALYZER MODULE ====================
export const LogAnalyzerView: React.FC = () => {
  const { createIncident, user } = useXiphos();
  const [rawLogs, setRawLogs] = useState('');
  const [analysis, setAnalysis] = useState<LogAnalysisResult | null>(null);
  const [aiSummary, setAiSummary] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [sevFilter, setSevFilter] = useState('All');
  const [busy, setBusy] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [incidentNotice, setIncidentNotice] = useState<string | null>(null);

  const runLogAnalysis = async (content = rawLogs, state: 'ANALYZED' | 'DEMO' = 'ANALYZED') => {
    if (!content.trim()) {
      setError('Paste or upload log entries first.');
      return;
    }
    setBusy(true);
    setError(null);
    setAiSummary(null);
    try {
      const resp = await fetch('/api/analyze/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content, dataState: state }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Log parsing failed.');
      setAnalysis(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse logs.');
    } finally {
      setBusy(false);
    }
  };

  const generateAiLogSummary = async () => {
    if (!analysis) return;
    setAiBusy(true);
    setError(null);
    try {
      const resp = await fetch('/api/ai/analyze-logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          totalLines: analysis.totalLines,
          suspiciousCount: analysis.suspiciousCount,
          privilegeEscalations: analysis.privilegeEscalations,
          ransomwareIndicators: analysis.ransomwareIndicators,
          clusters: analysis.correlatedGroups.map((g) => `${g.title}: ${g.summary}`),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'AI log summary failed.');
      setAiSummary(data.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach Gemini AI.');
    } finally {
      setAiBusy(false);
    }
  };

  const handleUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? '');
      setRawLogs(text);
      runLogAnalysis(text, 'ANALYZED');
    };
    reader.readAsText(file);
  };

  const filteredEntries = useMemo(() => {
    if (!analysis) return [];
    const q = searchTerm.toLowerCase();
    return analysis.entries.filter((entry) => {
      if (sevFilter !== 'All' && entry.severity !== sevFilter) return false;
      if (
        q &&
        !entry.rawMessage.toLowerCase().includes(q) &&
        !entry.ipAddress.toLowerCase().includes(q) &&
        !entry.source.toLowerCase().includes(q) &&
        !entry.category.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [analysis, searchTerm, sevFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Security Log Analyzer</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Parse CSV, JSON, TXT, Syslog &amp; auth logs to detect brute-force clusters, privilege escalation, and ransomware indicators
          </p>
        </div>
        <label className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-white border border-[#D8CBA8] text-xs font-semibold text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer">
          <Upload className="w-3.5 h-3.5 text-[#785300]" />
          Upload Log File
          <input type="file" accept=".log,.txt,.csv,.json" onChange={handleUpload} className="sr-only" />
        </label>
      </div>

      <div className="xiphos-surface rounded-xl p-5 space-y-3">
        <label htmlFor="log-raw-input" className="block text-xs font-semibold text-[#3F382E]">
          Log Stream Input (Syslog / Auth / JSON / CSV)
        </label>
        <textarea
          id="log-raw-input"
          rows={6}
          value={rawLogs}
          onChange={(e) => setRawLogs(e.target.value)}
          placeholder="Paste authentication, firewall, syslog, JSON, or CSV security logs here, or click Upload Log File above..."
          className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg p-3 font-mono text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
        />
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => runLogAnalysis(rawLogs, 'ANALYZED')}
            className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer"
          >
            {busy ? 'Parsing Logs...' : 'Analyze Security Logs'}
          </button>
          {analysis && (
            <button
              type="button"
              disabled={aiBusy}
              onClick={generateAiLogSummary}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#EFE3BE] border border-[#996E00] text-[#634300] text-xs font-semibold hover:bg-[#FDE68A] disabled:opacity-60 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {aiBusy ? 'Summarizing...' : 'Generate AI Incident Summary'}
            </button>
          )}
        </div>
        {error && (
          <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
            {error}
          </div>
        )}
        {incidentNotice && (
          <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
            {incidentNotice}
          </div>
        )}
      </div>

      {analysis && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Parsed Log Events</p>
              <p className="font-mono text-2xl font-semibold text-[#1B1711] mt-1">{analysis.totalLines}</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Suspicious Events</p>
              <p className="font-mono text-2xl font-semibold text-[#C26B00] mt-1">{analysis.suspiciousCount}</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Privilege Escalations</p>
              <p className="font-mono text-2xl font-semibold text-[#B91C1C] mt-1">{analysis.privilegeEscalations}</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Ransomware Indicators</p>
              <p className="font-mono text-2xl font-semibold text-[#B91C1C] mt-1">{analysis.ransomwareIndicators}</p>
            </div>
          </div>

          {aiSummary && (
            <div className="xiphos-surface rounded-xl p-5 border border-[#B8860B]/50 bg-[#FAF8F1] space-y-2">
              <h2 className="font-display text-sm font-bold text-[#785300]">
                AI-Generated Log Incident Summary (Gemini)
              </h2>
              <div className="text-xs text-[#1B1711] whitespace-pre-wrap leading-relaxed">{aiSummary}</div>
            </div>
          )}

          {analysis.correlatedGroups.length > 0 && (
            <div className="xiphos-surface rounded-xl p-5 space-y-3">
              <h2 className="font-display text-sm font-bold text-[#1B1711]">
                Correlated Threat Groups ({analysis.correlatedGroups.length})
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {analysis.correlatedGroups.map((grp) => (
                  <div key={grp.id} className="p-4 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span
                        className={
                          grp.severity === 'Critical' ? 'text-[#B91C1C] font-semibold' : 'text-[#C26B00] font-semibold'
                        }
                      >
                        {grp.severity}
                      </span>
                      <span className="font-mono text-[#5C5344]">{grp.eventCount} events</span>
                    </div>
                    <p className="text-xs font-bold text-[#1B1711]">{grp.title}</p>
                    <p className="text-xs text-[#57534E]">{grp.summary}</p>
                    <button
                      type="button"
                      onClick={async () => {
                        await createIncident({
                          title: grp.title,
                          description: grp.summary,
                          severity: grp.severity,
                          priority: grp.severity === 'Critical' ? 'P1' : 'P2',
                          assignee: user?.email ?? 'soc-analyst@xiphos.local',
                          dataState: 'ANALYZED',
                        });
                        setIncidentNotice(`Created incident from correlated log group "${grp.title}".`);
                      }}
                      className="text-xs font-semibold text-[#785300] hover:underline cursor-pointer"
                    >
                      Create Incident →
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Searchable Log Explorer */}
          <div className="xiphos-surface rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-display text-base font-bold text-[#1B1711]">
                Searchable Log Explorer ({filteredEntries.length})
              </h2>
              <div className="flex flex-wrap items-center gap-2.5">
                <input
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Filter by IP, source, or keyword..."
                  aria-label="Filter parsed log entries"
                  className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-1.5 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00]"
                />
                <select
                  aria-label="Filter logs by severity"
                  value={sevFilter}
                  onChange={(e) => setSevFilter(e.target.value)}
                  className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-1.5 text-xs text-[#1B1711]"
                >
                  <option value="All">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Info">Info</option>
                </select>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#E6DDBE] text-[11px] font-semibold text-[#5C5344]">
                    <th className="py-2 pr-3">Source / Type</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">IP Address</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Raw Event</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F2ECDB]">
                  {filteredEntries.map((e) => (
                    <tr key={e.id} className="hover:bg-[#FAF8F1]">
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <span className="font-mono text-[#1B1711] font-medium">{e.source}</span>
                        <span className="text-[#6B604C]"> · {e.eventType}</span>
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap font-semibold">
                        <span
                          className={
                            e.severity === 'Critical'
                              ? 'text-[#B91C1C]'
                              : e.severity === 'High'
                                ? 'text-[#C26B00]'
                                : e.severity === 'Medium'
                                  ? 'text-[#785300]'
                                  : 'text-[#5C5344]'
                          }
                        >
                          {e.severity}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#3F382E] whitespace-nowrap">{e.ipAddress}</td>
                      <td className="py-2.5 pr-3 text-[#3F382E] whitespace-nowrap">{e.status}</td>
                      <td className="py-2.5 font-mono text-[11px] text-[#5C5344] max-w-md truncate">
                        {e.rawMessage}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

// ==================== THREAT INTELLIGENCE CENTER ====================
export const ThreatIntelligenceView: React.FC = () => {
  const { integrations } = useXiphos();
  const [iocType, setIocType] = useState<'ip' | 'domain' | 'hash'>('ip');
  const [iocValue, setIocValue] = useState('');
  const [lookupResult, setLookupResult] = useState<{
    query: string;
    type: string;
    checkedAt: string;
    results: Array<{
      source: string;
      configured: boolean;
      dataState: string;
      status: string;
      riskSignal: string;
      details: string;
      checkedAt: string;
    }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runLookup = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!iocValue.trim()) {
      setError('Enter an IP address, domain name, or cryptographic file hash to look up.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const resp = await fetch('/api/intel/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: iocType, value: iocValue.trim() }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Intelligence lookup failed.');
      setLookupResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to perform intelligence lookup.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-[#1B1711]">Threat Intelligence Center</h1>
        <p className="text-sm text-[#5C5344] mt-0.5">
          Check IP, domain, and file hash reputation across live configured feeds (VirusTotal, AbuseIPDB, OTX, NVD, CISA KEV)
        </p>
      </div>

      {/* Indicator Reputation Lookup */}
      <form onSubmit={runLookup} className="xiphos-surface rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          {([
            { id: 'ip', label: 'IP Reputation' },
            { id: 'domain', label: 'Domain Reputation' },
            { id: 'hash', label: 'File Hash Reputation' },
          ] as const).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setIocType(t.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer border ${
                iocType === t.id
                  ? 'bg-[#EFE3BE] border-[#996E00] text-[#634300]'
                  : 'bg-[#FAF8F1] border-[#DDD2B6] text-[#5C5344] hover:text-[#1B1711]'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
            aria-label="Indicator value"
            placeholder={
              iocType === 'ip'
                ? 'Enter IPv4 or IPv6 address...'
                : iocType === 'domain'
                  ? 'Enter domain name...'
                  : 'Enter SHA-256, SHA-1, or MD5 file hash...'
            }
            className="flex-1 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3.5 py-2.5 font-mono text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
          />
          <button
            type="submit"
            disabled={busy}
            className="px-5 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
          >
            {busy ? 'Querying Feeds...' : 'Check Reputation'}
          </button>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
            {error}
          </div>
        )}
      </form>

      {lookupResult && (
        <div className="xiphos-surface rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-base font-bold text-[#1B1711]">
              Intelligence Attribution for <span className="font-mono text-[#785300]">{lookupResult.query}</span>
            </h2>
            <span className="font-mono text-xs text-[#6B604C]">
              Checked {new Date(lookupResult.checkedAt).toLocaleString()}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {lookupResult.results.map((r, i) => (
              <div key={i} className="p-4 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#1B1711]">{r.source}</span>
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      r.configured ? 'text-[#15803D]' : 'text-[#6B604C]'
                    }`}
                  >
                    {r.configured ? r.dataState : 'UNCONFIGURED'}
                  </span>
                </div>
                <p
                  className={`font-semibold ${
                    r.riskSignal === 'Malicious'
                      ? 'text-[#B91C1C]'
                      : r.riskSignal === 'Suspicious'
                        ? 'text-[#C26B00]'
                        : r.riskSignal === 'Clean'
                          ? 'text-[#15803D]'
                          : 'text-[#3F382E]'
                  }`}
                >
                  {r.status}
                </p>
                <p className="text-[#5C5344]">{r.details}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Feed Connection Matrix */}
      <div className="xiphos-surface rounded-xl p-5 space-y-4">
        <div>
          <h2 className="font-display text-base font-bold text-[#1B1711]">External Feed Connection Status</h2>
          <p className="text-xs text-[#5C5344] mt-0.5">
            XIPHOS never presents unconfigured integrations as live feeds. Configure optional API keys via server environment variables.
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {integrations.map((intg) => (
            <div key={intg.id} className="p-4 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-1.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[#1B1711]">{intg.name}</span>
                <span
                  className={`font-mono text-[11px] font-semibold shrink-0 ${
                    intg.mode === 'LIVE'
                      ? 'text-[#15803D]'
                      : intg.mode === 'PUBLIC_API'
                        ? 'text-[#785300]'
                        : 'text-[#C26B00]'
                  }`}
                >
                  {intg.mode === 'PUBLIC_API' ? 'LIVE (PUBLIC)' : intg.mode}
                </span>
              </div>
              <p className="text-[#5C5344]">{intg.description}</p>
              {intg.envVar && !intg.configured && (
                <p className="font-mono text-[11px] text-[#6B604C]">Server env: {intg.envVar}</p>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
