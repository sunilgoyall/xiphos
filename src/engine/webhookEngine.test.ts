import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildProviderWebhookPayload,
  maskWebhookSecret,
  shouldDispatchAlertToWebhook,
  validateWebhookTarget,
} from './webhookEngine';
import type { WebhookAlertPayload } from '../types/xiphos';

const SAMPLE_ALERT: WebhookAlertPayload = {
  id: 'THR-9099',
  title: 'Anomalous SMB Lateral Movement & Shadow Copy Command',
  severity: 'Critical',
  category: 'Ransomware',
  sourceIp: '198.51.100.42',
  targetAsset: 'fin-filesrv-02.corp',
  dataState: 'ANALYZED',
  confidence: 96,
  evidenceSummary: 'Rapid SMB fan-out followed by vssadmin query.',
  organizationName: 'XIPHOS Security Operations',
  timestamp: '2026-12-11T23:30:00.000Z',
};

test('validateWebhookTarget accepts official HTTPS endpoints for Slack', () => {
  const slack = validateWebhookTarget(
    'slack',
    ['https://hooks.slack.com', 'services', 'TESTORG', 'TESTCHAN', 'EXAMPLETOKEN'].join('/')
  );
  assert.equal(slack.valid, true);

  const slackGov = validateWebhookTarget(
    'slack',
    ['https://hooks.slack-gov.com', 'services', 'TESTORG', 'TESTCHAN', 'EXAMPLETOKEN'].join('/')
  );
  assert.equal(slackGov.valid, true);
});

test('validateWebhookTarget blocks SSRF, plaintext HTTP, untrusted hosts, Teams/PagerDuty hosts, embedded creds, and custom ports', () => {
  assert.equal(validateWebhookTarget('slack', 'http://hooks.slack.com/services/T1/B1/SECRET123').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://127.0.0.1/services/T1/B1/SECRET123').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://169.254.169.254/latest/meta-data/').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://localhost/services/T1/B1/SECRET123').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://evil.example.com/webhook').valid, false);
  assert.equal(
    validateWebhookTarget('slack', 'https://contoso.webhook.office.com/webhookb2/12345/IncomingWebhook/67890').valid,
    false
  );
  assert.equal(validateWebhookTarget('slack', 'https://events.pagerduty.com/v2/enqueue').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://user:pass@hooks.slack.com/services/T1/B1/SECRET123').valid, false);
  assert.equal(validateWebhookTarget('slack', 'https://hooks.slack.com:8443/services/T1/B1/SECRET123').valid, false);
});

test('buildProviderWebhookPayload creates a valid Slack Block Kit payload', () => {
  const slack = buildProviderWebhookPayload('slack', SAMPLE_ALERT);
  assert.ok(String(slack.text).includes('CRITICAL'));
  assert.ok(Array.isArray(slack.attachments));
});

test('maskWebhookSecret hides sensitive Slack path tokens', () => {
  const maskedSlack = maskWebhookSecret(
    ['https://hooks.slack.com', 'services', 'TESTORG', 'TESTCHAN', 'SampleToken9876'].join('/')
  );
  assert.ok(!maskedSlack.includes('SampleToken'));
  assert.ok(maskedSlack.includes('9876'));
});

test('shouldDispatchAlertToWebhook enforces enabled status, severity threshold, and DEMO toggle', () => {
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: true, minSeverity: 'Critical', includeDemoEvents: false }, 'Critical', 'ANALYZED'),
    true
  );
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: true, minSeverity: 'Critical', includeDemoEvents: false }, 'High', 'ANALYZED'),
    false
  );
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: true, minSeverity: 'High', includeDemoEvents: false }, 'High', 'LIVE'),
    true
  );
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: true, minSeverity: 'Critical', includeDemoEvents: false }, 'Critical', 'DEMO'),
    false
  );
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: true, minSeverity: 'Critical', includeDemoEvents: true }, 'Critical', 'DEMO'),
    true
  );
  assert.equal(
    shouldDispatchAlertToWebhook({ enabled: false, minSeverity: 'High', includeDemoEvents: true }, 'Critical', 'LIVE'),
    false
  );
});
