import React, { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Upload, AlertCircle, CheckCircle2, Network } from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';

const TOOLTIP_STYLE = {
  backgroundColor: '#FFFFFF',
  borderColor: '#E5DAC0',
  borderRadius: '8px',
  fontSize: '12px',
  color: '#181512',
};

export const NetworkAnalyzerView: React.FC = () => {
  const { networkFlows, mergeNetworkFlows } = useXiphos();
  const [format, setFormat] = useState<'csv' | 'json' | 'zeek' | 'suricata'>('csv');
  const [rawInput, setRawInput] = useState('');
  const [onlySuspicious, setOnlySuspicious] = useState(false);
  const [protoFilter, setProtoFilter] = useState('All');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const filteredFlows = useMemo(() => {
    return networkFlows.filter((f) => {
      if (onlySuspicious && !f.suspicious) return false;
      if (protoFilter !== 'All' && f.protocol !== protoFilter) return false;
      return true;
    });
  }, [networkFlows, onlySuspicious, protoFilter]);

  const stats = useMemo(() => {
    const bytesIn = networkFlows.reduce((s, f) => s + f.bytesIn, 0);
    const bytesOut = networkFlows.reduce((s, f) => s + f.bytesOut, 0);
    const suspicious = networkFlows.filter((f) => f.suspicious).length;
    const uniqueIps = new Set(networkFlows.map((f) => f.sourceIp)).size;
    return { bytesIn, bytesOut, suspicious, uniqueIps };
  }, [networkFlows]);

  const protoChart = useMemo(() => {
    const map = new Map<string, { protocol: string; inboundKB: number; outboundKB: number }>();
    for (const f of networkFlows) {
      const curr = map.get(f.protocol) ?? { protocol: f.protocol, inboundKB: 0, outboundKB: 0 };
      curr.inboundKB += Math.round(f.bytesIn / 1024);
      curr.outboundKB += Math.round(f.bytesOut / 1024);
      map.set(f.protocol, curr);
    }
    return Array.from(map.values());
  }, [networkFlows]);

  const analyzeFlows = async (content = rawInput, fmt = format) => {
    if (!content.trim()) {
      setError('Paste or upload a CSV, JSON, Zeek conn.log, or Suricata EVE flow file first.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch('/api/analyze/network', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content, format: fmt }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to parse network flows.');
      mergeNetworkFlows(data.flows);
      setNotice(`Analyzed ${data.count} flows (${data.suspiciousCount} flagged suspicious · State: ANALYZED).`);
      setRawInput('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network flow parsing error.');
    } finally {
      setBusy(false);
    }
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? '');
      const detectedFmt = file.name.endsWith('.json') || file.name.endsWith('.eve') ? 'json' : 'csv';
      setFormat(detectedFmt);
      setRawInput(text);
    };
    reader.readAsText(file);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">Network Traffic Analyzer</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Inspect incoming/outgoing flows, protocol distribution, port activity, and Zeek / Suricata / PCAP-JSON exports
          </p>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Inbound Volume</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#785300] mt-1">
            {(stats.bytesIn / 1_000_000).toFixed(2)} MB
          </p>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Outbound Volume</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#15803D] mt-1">
            {(stats.bytesOut / 1_000_000).toFixed(2)} MB
          </p>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Suspicious Connections</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#B91C1C] mt-1">
            {stats.suspicious}
          </p>
        </div>
        <div className="xiphos-surface rounded-xl p-4">
          <p className="text-xs text-[#5C5344]">Active Source IPs</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
            {stats.uniqueIps}
          </p>
        </div>
      </div>

      {/* Chart + Upload Ingestion */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-6 xiphos-surface rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="font-display text-sm font-bold text-[#1B1711]">Traffic Volume by Protocol (KB)</h2>
              <p className="text-xs text-[#5C5344]">Inbound vs Outbound distribution</p>
            </div>
            <Network className="w-4 h-4 text-[#8C6200]" />
          </div>
          {protoChart.length === 0 ? (
            <div className="flex-1 min-h-[230px] rounded-lg bg-[#FAF8F1] border border-[#E6DDBE] flex flex-col items-center justify-center text-center p-4">
              <p className="text-xs font-semibold text-[#1B1711]">No network flow telemetry ingested</p>
              <p className="text-[11px] text-[#6B604C] mt-1 max-w-xs">
                Upload or paste CSV, JSON, Zeek, or Suricata flow exports on the right to visualize protocol volumes.
              </p>
            </div>
          ) : (
            <div className="h-[230px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={protoChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#EFE8D5" />
                  <XAxis dataKey="protocol" stroke="#57534E" fontSize={11} />
                  <YAxis stroke="#7D7466" fontSize={11} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="inboundKB" name="Inbound KB" fill="#B8860B" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="outboundKB" name="Outbound KB" fill="#15803D" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="lg:col-span-6 xiphos-surface rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-sm font-bold text-[#1B1711]">Ingest Flow Capture (CSV / JSON / Zeek / Suricata)</h2>
              <p className="text-xs text-[#5C5344]">Authorized offline flow analysis or exported Wireshark PCAP-JSON</p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer shrink-0">
              <Upload className="w-3.5 h-3.5 text-[#785300]" />
              Choose File
              <input type="file" accept=".csv,.json,.log,.txt,.eve" onChange={handleFile} className="sr-only" />
            </label>
          </div>

          <div className="flex items-center gap-2">
            {(['csv', 'json', 'zeek', 'suricata'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFormat(f)}
                className={`px-3 py-1.5 rounded-md text-xs font-mono font-semibold uppercase cursor-pointer border ${
                  format === f
                    ? 'bg-[#EFE3BE] border-[#996E00] text-[#634300]'
                    : 'bg-[#FAF8F1] border-[#DDD2B6] text-[#5C5344] hover:text-[#1B1711]'
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          <textarea
            value={rawInput}
            onChange={(e) => setRawInput(e.target.value)}
            rows={5}
            placeholder="Paste CSV, JSON, Zeek TSV, or Suricata EVE lines here..."
            aria-label="Network flow data input"
            className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg p-3 font-mono text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
          />

          {error && (
            <div className="p-2.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-[#B91C1C]" />
              {error}
            </div>
          )}
          {notice && (
            <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#15803D]" />
              {notice}
            </div>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={() => analyzeFlows()}
            className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer"
          >
            {busy ? 'Analyzing Flows...' : 'Analyze Network Flows'}
          </button>
        </div>
      </div>

      {/* Flow History Table */}
      <div className="xiphos-surface rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-base font-bold text-[#1B1711]">Network Event History ({filteredFlows.length})</h2>
          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Filter by protocol"
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
              className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-2.5 py-1.5 text-xs text-[#1B1711]"
            >
              <option value="All">All Protocols</option>
              {['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'SMB', 'ICMP'].map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <label className="inline-flex items-center gap-2 text-xs text-[#3F382E] cursor-pointer">
              <input
                type="checkbox"
                checked={onlySuspicious}
                onChange={(e) => setOnlySuspicious(e.target.checked)}
                className="accent-[#8C6200]"
              />
              Suspicious connections only
            </label>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#E6DDBE] text-[11px] font-semibold text-[#5C5344]">
                <th className="py-2.5 pr-3">Source → Destination</th>
                <th className="py-2.5 pr-3">Proto / Port</th>
                <th className="py-2.5 pr-3 text-right">In / Out</th>
                <th className="py-2.5 pr-3">Source Format</th>
                <th className="py-2.5 pr-3">Verdict</th>
                <th className="py-2.5">Detection Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F2ECDB]">
              {filteredFlows.map((f) => (
                <tr key={f.id} className="hover:bg-[#FAF8F1]">
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-[#1B1711] whitespace-nowrap">
                    {f.sourceIp}:{f.sourcePort} → {f.destIp}:{f.destPort}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[#3F382E]">
                    {f.protocol} / {f.destPort}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-right text-[#3F382E] whitespace-nowrap">
                    {(f.bytesIn / 1024).toFixed(1)}K / {(f.bytesOut / 1024).toFixed(1)}K
                  </td>
                  <td className="py-2.5 pr-3 text-[#5C5344] font-mono text-[11px]">
                    {f.sourceFormat} · {f.dataState}
                  </td>
                  <td className="py-2.5 pr-3 font-semibold whitespace-nowrap">
                    <span
                      className={
                        f.severity === 'Critical'
                          ? 'text-[#B91C1C]'
                          : f.severity === 'High'
                            ? 'text-[#C26B00]'
                            : 'text-[#15803D]'
                      }
                    >
                      {f.suspicious ? f.severity : 'Normal'}
                    </span>
                  </td>
                  <td className="py-2.5 text-[#5C5344]">{f.reason || 'Baseline traffic pattern'}</td>
                </tr>
              ))}
              {filteredFlows.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#6B604C]">
                    No network flows recorded yet. Upload or paste flow logs above to analyze traffic patterns.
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
