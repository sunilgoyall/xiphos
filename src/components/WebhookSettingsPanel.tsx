import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Code2,
  Lock,
  Plus,
  Send,
  Trash2,
  Webhook,
} from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import {
  buildProviderWebhookPayload,
  maskWebhookSecret,
} from '../engine/webhookEngine';

export const WebhookSettingsPanel: React.FC = () => {
  const {
    user,
    settings,
    webhooks,
    webhookDeliveries,
    addWebhook,
    toggleWebhook,
    removeWebhook,
    testWebhook,
  } = useXiphos();

  const isAdmin = user?.role === 'Administrator';

  const [label, setLabel] = useState('');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [minSeverity, setMinSeverity] = useState<'Critical' | 'High'>('Critical');
  const [includeDemoEvents, setIncludeDemoEvents] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [showPreview, setShowPreview] = useState(false);

  const samplePayload = useMemo(
    () =>
      buildProviderWebhookPayload('slack', {
        id: 'THR-9041',
        title: 'Anomalous SMB Lateral Movement & Shadow Copy Command',
        severity: 'Critical',
        category: 'Ransomware',
        sourceIp: '198.51.100.42',
        targetAsset: 'fin-filesrv-02.corp',
        dataState: 'ANALYZED',
        confidence: 96,
        evidenceSummary: 'Rapid SMB port 445 fan-out followed by vssadmin shadow-copy query.',
        organizationName: settings.organizationName,
        timestamp: new Date().toISOString(),
      }),
    [settings.organizationName]
  );

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setStatusMsg(null);
    try {
      const created = await addWebhook({
        provider: 'slack',
        label: label.trim() || 'Slack Critical Alerts',
        endpointUrl,
        minSeverity,
        includeDemoEvents,
      });
      setLabel('');
      setEndpointUrl('');
      setStatusMsg({
        kind: 'ok',
        text: `Slack webhook "${created.label}" enabled for ${created.minSeverity}+ real-time alerts.`,
      });
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save webhook configuration.');
    }
  };

  const handleTest = async (id: string) => {
    setTestingId(id);
    setStatusMsg(null);
    try {
      const delivery = await testWebhook(id);
      setStatusMsg({
        kind: delivery.outcome === 'Delivered' ? 'ok' : 'warn',
        text: `${delivery.channelLabel}: ${delivery.message} (${delivery.latencyMs}ms)`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'warn',
        text: err instanceof Error ? err.message : 'Webhook test failed.',
      });
    } finally {
      setTestingId(null);
    }
  };

  const activeCount = webhooks.filter((w) => w.enabled).length;

  return (
    <section
      aria-label="Real-Time Slack Alert Webhooks"
      className="xiphos-surface rounded-xl p-6 space-y-5 border border-[#B8860B]/45"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#E6DDBE] pb-4">
        <div>
          <div className="flex items-center gap-2 text-[#1B1711] font-display font-bold text-base">
            <Webhook className="w-4 h-4 text-[#8C6200]" />
            Real-Time Slack Alert Webhooks
          </div>
          <p className="text-xs text-[#5C5344] mt-1">
            Automatically push newly detected Critical or High-severity threats to Slack channels over encrypted, host-verified HTTPS incoming webhooks.
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs font-mono">
          <span className={activeCount > 0 ? 'text-[#15803D] font-semibold' : 'text-[#5C5344]'}>
            {activeCount} Active Channel{activeCount === 1 ? '' : 's'}
          </span>
          {!isAdmin && (
            <span className="inline-flex items-center gap-1 text-[#C26B00] font-semibold">
              <Lock className="w-3.5 h-3.5" />
              Admin Required
            </span>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Add Slack Webhook Form */}
        <form onSubmit={handleCreate} noValidate className="xl:col-span-6 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="wh-label" className="block text-xs font-medium text-[#3F382E] mb-1">
                Slack Channel Label
              </label>
              <input
                id="wh-label"
                disabled={!isAdmin}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="#soc-critical-alerts"
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00] disabled:opacity-50"
              />
            </div>

            <div>
              <label htmlFor="wh-severity" className="block text-xs font-medium text-[#3F382E] mb-1">
                Trigger Threshold
              </label>
              <select
                id="wh-severity"
                disabled={!isAdmin}
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as 'Critical' | 'High')}
                className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00] disabled:opacity-50"
              >
                <option value="Critical">Critical Alerts Only</option>
                <option value="High">High &amp; Critical Alerts</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="wh-url" className="block text-xs font-medium text-[#3F382E] mb-1">
              Slack Incoming Webhook URL
            </label>
            <input
              id="wh-url"
              type="url"
              disabled={!isAdmin}
              value={endpointUrl}
              onChange={(e) => setEndpointUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/<WORKSPACE_ID>/<CHANNEL_ID>/<TOKEN>"
              className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs font-mono text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00] disabled:opacity-50"
            />
            <p className="text-[11px] text-[#6B604C] mt-1">
              Accepts official <span className="font-mono">hooks.slack.com</span> or{' '}
              <span className="font-mono">hooks.slack-gov.com</span> HTTPS incoming webhook URLs (Block Kit formatted).
            </p>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-[#3F382E] cursor-pointer">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={includeDemoEvents}
              onChange={(e) => setIncludeDemoEvents(e.target.checked)}
              className="accent-[#8C6200]"
            />
            Also dispatch simulated SOC drill events (DEMO telemetry)
          </label>

          {formError && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2"
            >
              <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
              <span>{formError}</span>
            </div>
          )}

          {statusMsg && (
            <div
              role="status"
              className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                statusMsg.kind === 'ok'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                  : 'bg-amber-50 border-amber-200 text-amber-900'
              }`}
            >
              <CheckCircle2
                className={`w-4 h-4 shrink-0 mt-0.5 ${
                  statusMsg.kind === 'ok' ? 'text-[#15803D]' : 'text-[#C26B00]'
                }`}
              />
              <span>{statusMsg.text}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="submit"
              disabled={!isAdmin}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-50 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Slack Channel
            </button>
            <button
              type="button"
              onClick={() => setShowPreview((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5 text-[#785300]" />
              {showPreview ? 'Hide Payload Format' : 'Preview Payload'}
            </button>
          </div>

          {showPreview && (
            <div className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-1.5">
              <p className="text-[11px] font-mono font-semibold text-[#785300]">
                Slack Block Kit Alert Payload Preview
              </p>
              <pre className="text-[11px] font-mono text-[#3F382E] overflow-x-auto max-h-48">
                {JSON.stringify(samplePayload, null, 2)}
              </pre>
            </div>
          )}
        </form>

        {/* Right: Configured Channels & Delivery History */}
        <div className="xl:col-span-6 space-y-4">
          <div className="space-y-2.5">
            <p className="text-xs font-semibold text-[#1B1711]">
              Configured Slack Channels ({webhooks.length})
            </p>
            {webhooks.length === 0 ? (
              <div className="p-6 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-1.5">
                <Webhook className="w-6 h-6 text-[#8C6200] mx-auto" />
                <p className="text-xs font-medium text-[#1B1711]">No Slack alert webhooks configured yet.</p>
                <p className="text-[11px] text-[#5C5344]">
                  Add a Slack incoming webhook URL to route Critical alerts in real time.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5">
                {webhooks.map((w) => (
                  <div
                    key={w.id}
                    className={`p-3.5 rounded-lg bg-[#FAF8F1] border flex flex-col gap-2.5 ${
                      w.enabled ? 'border-[#D8CBA8]' : 'border-[#EAE2CC] opacity-75'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-mono text-[11px] text-[#785300] font-semibold">
                            Slack
                          </span>
                          <span className="text-[#C7BA9C]">·</span>
                          <span className="font-semibold text-[#1B1711] truncate">{w.label}</span>
                        </div>
                        <p className="font-mono text-[11px] text-[#5C5344] mt-0.5 truncate">
                          {maskWebhookSecret(w.endpointUrl)}
                        </p>
                      </div>
                      <span
                        className={`font-mono text-[11px] font-semibold shrink-0 ${
                          w.enabled ? 'text-[#15803D]' : 'text-[#6B604C]'
                        }`}
                      >
                        {w.enabled ? 'ENABLED' : 'PAUSED'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#DDD2B6] text-[11px]">
                      <span className="font-mono text-[#5C5344]">
                        Threshold: {w.minSeverity}+ · {w.includeDemoEvents ? 'LIVE + DEMO' : 'LIVE/ANALYZED'}
                        {w.lastStatus && (
                          <>
                            {' · '}
                            <span
                              className={
                                w.lastStatus === 'Delivered' ? 'text-[#15803D] font-semibold' : 'text-[#C26B00] font-semibold'
                              }
                            >
                              Last: {w.lastStatus}
                            </span>
                          </>
                        )}
                      </span>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!isAdmin || testingId === w.id}
                          onClick={() => void handleTest(w.id)}
                          aria-label={`Send test alert to ${w.label}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white border border-[#D8CBA8] text-[#1B1711] font-medium hover:border-[#996E00] hover:bg-[#F3EBD3] disabled:opacity-50 cursor-pointer"
                        >
                          <Send className="w-3 h-3 text-[#785300]" />
                          {testingId === w.id ? 'Sending...' : 'Send Test'}
                        </button>
                        <button
                          type="button"
                          disabled={!isAdmin}
                          onClick={() => void toggleWebhook(w.id)}
                          aria-label={`${w.enabled ? 'Pause' : 'Enable'} ${w.label}`}
                          className="px-2.5 py-1 rounded bg-white border border-[#D8CBA8] text-[#57534E] hover:text-[#1B1711] hover:border-[#996E00] disabled:opacity-50 cursor-pointer"
                        >
                          {w.enabled ? 'Pause' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          disabled={!isAdmin}
                          onClick={() => void removeWebhook(w.id)}
                          aria-label={`Remove ${w.label}`}
                          className="p-1 rounded text-[#6B604C] hover:text-[#B91C1C] disabled:opacity-50 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Delivery History */}
          {webhookDeliveries.length > 0 && (
            <div className="pt-3 border-t border-[#E6DDBE] space-y-2">
              <p className="text-xs font-semibold text-[#1B1711]">
                Recent Webhook Deliveries ({webhookDeliveries.length})
              </p>
              <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                {webhookDeliveries.slice(0, 8).map((d) => (
                  <div
                    key={d.id}
                    className="p-2.5 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-[11px] flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="text-[#1B1711] font-medium truncate">
                        [Slack] {d.channelLabel} — {d.alertTitle}
                      </p>
                      <p className="text-[#5C5344] font-mono truncate">{d.message}</p>
                    </div>
                    <div className="text-right font-mono shrink-0">
                      <span
                        className={
                          d.outcome === 'Delivered' ? 'text-[#15803D] font-semibold' : 'text-[#C26B00] font-semibold'
                        }
                      >
                        {d.outcome}
                        {d.httpStatus ? ` (${d.httpStatus})` : ''}
                      </span>
                      <p className="text-[#6B604C]">
                        {d.latencyMs}ms · {new Date(d.timestamp).toLocaleTimeString()}
                      </p>
                    </div>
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
