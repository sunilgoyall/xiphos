import { isPrivateOrRestrictedHost } from './analyzers';
import type {
  DataState,
  Severity,
  WebhookAlertPayload,
  WebhookChannelConfig,
  WebhookProvider,
} from '../types/xiphos';

export interface WebhookValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  error?: string;
}

function isAllowedSlackHost(hostname: string, pathname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    (host === 'hooks.slack.com' || host === 'hooks.slack-gov.com') &&
    pathname.startsWith('/services/') &&
    pathname.length > '/services/'.length + 5
  );
}

export function validateWebhookTarget(
  provider: WebhookProvider,
  rawUrl: string
): WebhookValidationResult {
  if (provider !== 'slack') {
    return { valid: false, error: 'Only Slack incoming webhooks are enabled.' };
  }

  const candidate = rawUrl.trim();
  if (!candidate) {
    return { valid: false, error: 'Slack webhook endpoint URL is required.' };
  }
  if (candidate.length > 2048) {
    return { valid: false, error: 'Webhook URL exceeds maximum permitted length.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Enter a valid HTTPS Slack webhook URL.' };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, error: 'Only encrypted HTTPS webhook endpoints are permitted.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Embedded credentials in webhook URLs are not permitted.' };
  }
  if (parsed.port) {
    return { valid: false, error: 'Custom TCP ports are not permitted on provider webhooks.' };
  }
  if (isPrivateOrRestrictedHost(parsed.hostname)) {
    return {
      valid: false,
      error: 'Private, loopback, and cloud metadata network addresses are blocked.',
    };
  }
  if (!isAllowedSlackHost(parsed.hostname, parsed.pathname)) {
    return {
      valid: false,
      error: 'Slack webhooks must use https://hooks.slack.com/services/... (or hooks.slack-gov.com).',
    };
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

export function maskWebhookSecret(endpointUrl: string): string {
  try {
    const parsed = new URL(endpointUrl);
    const segments = parsed.pathname.split('/').filter(Boolean);
    if (segments.length <= 1) {
      return `${parsed.hostname}/••••`;
    }
    const tail = segments[segments.length - 1];
    const maskedTail = tail.length > 4 ? `••••${tail.slice(-4)}` : '••••';
    return `${parsed.hostname}/${segments[0]}/${maskedTail}`;
  } catch {
    return '••••';
  }
}

export function shouldDispatchAlertToWebhook(
  webhook: Pick<WebhookChannelConfig, 'enabled' | 'minSeverity' | 'includeDemoEvents'>,
  severity: Severity,
  dataState: DataState
): boolean {
  if (!webhook.enabled) return false;
  if (dataState === 'DEMO' && !webhook.includeDemoEvents) return false;
  if (webhook.minSeverity === 'Critical') {
    return severity === 'Critical';
  }
  return severity === 'Critical' || severity === 'High';
}

export function buildProviderWebhookPayload(
  _provider: WebhookProvider,
  alert: WebhookAlertPayload
): Record<string, unknown> {
  const sevColor =
    alert.severity === 'Critical'
      ? '#DC2626'
      : alert.severity === 'High'
        ? '#D97706'
        : '#D99B00';

  return {
    text: `[XIPHOS ${alert.severity.toUpperCase()}] ${alert.title} (${alert.sourceIp} -> ${alert.targetAsset})`,
    attachments: [
      {
        color: sevColor,
        blocks: [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: `XIPHOS ${alert.severity} Security Alert`,
              emoji: false,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*${alert.title}*\n${alert.evidenceSummary}`,
            },
          },
          {
            type: 'section',
            fields: [
              { type: 'mrkdwn', text: `*Severity:*\n${alert.severity}` },
              { type: 'mrkdwn', text: `*Category:*\n${alert.category}` },
              { type: 'mrkdwn', text: `*Source IP:*\n\`${alert.sourceIp}\`` },
              { type: 'mrkdwn', text: `*Target Asset:*\n\`${alert.targetAsset}\`` },
              { type: 'mrkdwn', text: `*Confidence:*\n${alert.confidence}%` },
              { type: 'mrkdwn', text: `*Data State:*\n${alert.dataState}` },
            ],
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `XIPHOS SOC · ${alert.organizationName} · Event ID: ${alert.id} · ${alert.timestamp}`,
              },
            ],
          },
        ],
      },
    ],
  };
}
