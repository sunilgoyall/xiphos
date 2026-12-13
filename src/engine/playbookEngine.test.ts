import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPlaybookExecutionSummary,
  evaluateAllPlaybooks,
  evaluatePlaybookRule,
  matchesThreatToAsset,
  normalizeHostIdentifier,
  PLAYBOOK_PRESETS,
  validatePlaybookRuleInput,
} from './playbookEngine';
import type { AuthorizedAsset, PlaybookRule, ThreatEvent } from '../types/xiphos';

const sampleAsset: AuthorizedAsset = {
  id: 'AST-1001',
  ownerId: 'u1',
  name: 'fin-filesrv-02.corp',
  assetType: 'Server',
  ipOrHost: '10.24.4.18',
  osOrStack: 'Ubuntu 22.04 LTS',
  criticality: 'Critical',
  authorized: true,
  openVulnerabilities: 1,
  lastScannedAt: '2026-12-12T00:00:00.000Z',
  quarantineStatus: 'Online',
};

const criticalAiThreat: ThreatEvent = {
  id: 'THR-9001',
  ownerId: 'u1',
  title: 'Suspicious PowerShell Encoded Command Execution',
  category: 'Malware',
  severity: 'Critical',
  dataState: 'ANALYZED',
  sourceIp: '198.51.100.91',
  targetAsset: 'fin-filesrv-02.corp',
  region: 'Europe',
  countryCode: 'DE',
  confidence: 94,
  status: 'Active',
  mlModel: 'Behavioral Anomaly Engine',
  evidenceSummary: 'Base64-encoded PowerShell payload attempting outbound C2 beacon.',
  timestamp: '2026-12-12T22:00:00.000Z',
};

const baseRule: PlaybookRule = {
  id: 'PB-1',
  name: 'Critical AI Host Quarantine',
  description: 'Quarantine compromised hosts on Critical AI threat classification.',
  enabled: true,
  minSeverity: 'Critical',
  minConfidence: 85,
  categories: [],
  autoRegisterUnknownHost: false,
  includeDemoEvents: false,
  actions: {
    quarantineHost: true,
    createP1Incident: true,
    blockThreat: true,
    notifySoc: true,
  },
  triggerCount: 0,
  createdAt: '2026-12-12T20:00:00.000Z',
};

test('normalizeHostIdentifier strips scheme, ports, paths, and trailing dots', () => {
  assert.equal(normalizeHostIdentifier('HTTPS://Fin-FileSrv-02.Corp:8443/api/v1'), 'fin-filesrv-02.corp');
  assert.equal(normalizeHostIdentifier('  10.24.4.18:443  '), '10.24.4.18');
  assert.equal(normalizeHostIdentifier('prod-api.internal.'), 'prod-api.internal');
});

test('matchesThreatToAsset matches by hostname, FQDN prefix, or IP', () => {
  assert.equal(matchesThreatToAsset(criticalAiThreat, sampleAsset), true);
  assert.equal(
    matchesThreatToAsset({ ...criticalAiThreat, targetAsset: '10.24.4.18' }, sampleAsset),
    true
  );
  assert.equal(
    matchesThreatToAsset({ ...criticalAiThreat, targetAsset: 'fin-filesrv-02' }, sampleAsset),
    true
  );
  assert.equal(
    matchesThreatToAsset({ ...criticalAiThreat, targetAsset: 'unrelated-host', sourceIp: '10.24.4.18' }, sampleAsset),
    true
  );
  assert.equal(
    matchesThreatToAsset({ ...criticalAiThreat, targetAsset: 'other-host.corp', sourceIp: '203.0.113.5' }, sampleAsset),
    false
  );
});

test('evaluatePlaybookRule triggers instant quarantine for matching Critical AI threat', () => {
  const result = evaluatePlaybookRule(baseRule, criticalAiThreat, [sampleAsset]);
  assert.equal(result.matched, true);
  assert.equal(result.assetsToQuarantine.length, 1);
  assert.equal(result.assetsToQuarantine[0].id, 'AST-1001');
  assert.equal(result.shouldAutoRegisterTargetHost, false);
});

test('evaluatePlaybookRule respects paused state, severity, confidence, demo toggle, and categories', () => {
  const paused = evaluatePlaybookRule({ ...baseRule, enabled: false }, criticalAiThreat, [sampleAsset]);
  assert.equal(paused.matched, false);

  const lowSev = evaluatePlaybookRule(baseRule, { ...criticalAiThreat, severity: 'High' }, [sampleAsset]);
  assert.equal(lowSev.matched, false);

  const lowConf = evaluatePlaybookRule(baseRule, { ...criticalAiThreat, confidence: 79 }, [sampleAsset]);
  assert.equal(lowConf.matched, false);

  const demoSkipped = evaluatePlaybookRule(baseRule, { ...criticalAiThreat, dataState: 'DEMO' }, [sampleAsset]);
  assert.equal(demoSkipped.matched, false);

  const demoAllowed = evaluatePlaybookRule(
    { ...baseRule, includeDemoEvents: true },
    { ...criticalAiThreat, dataState: 'DEMO' },
    [sampleAsset]
  );
  assert.equal(demoAllowed.matched, true);

  const categoryMismatch = evaluatePlaybookRule(
    { ...baseRule, categories: ['Ransomware'] },
    criticalAiThreat,
    [sampleAsset]
  );
  assert.equal(categoryMismatch.matched, false);
});

test('evaluatePlaybookRule supports auto-registering and quarantining unknown target hosts', () => {
  const res = evaluatePlaybookRule(
    { ...baseRule, autoRegisterUnknownHost: true },
    { ...criticalAiThreat, targetAsset: 'unmanaged-worker-09.corp' },
    [sampleAsset]
  );
  assert.equal(res.matched, true);
  assert.equal(res.assetsToQuarantine.length, 0);
  assert.equal(res.shouldAutoRegisterTargetHost, true);
  assert.equal(res.normalizedTargetHost, 'unmanaged-worker-09.corp');
});

test('evaluatePlaybookRule identifies already quarantined hosts without re-queuing them', () => {
  const quarantinedAsset: AuthorizedAsset = {
    ...sampleAsset,
    quarantineStatus: 'Quarantined',
    quarantinedAt: '2026-12-12T21:55:00.000Z',
  };
  const res = evaluatePlaybookRule(baseRule, criticalAiThreat, [quarantinedAsset]);
  assert.equal(res.matched, true);
  assert.equal(res.alreadyQuarantinedAssets.length, 1);
  assert.equal(res.assetsToQuarantine.length, 0);
});

test('validatePlaybookRuleInput rejects invalid names, confidence ranges, or empty actions', () => {
  assert.equal(validatePlaybookRuleInput(PLAYBOOK_PRESETS[0].config).valid, true);
  assert.equal(
    validatePlaybookRuleInput({ ...PLAYBOOK_PRESETS[0].config, name: 'ab' }).valid,
    false
  );
  assert.equal(
    validatePlaybookRuleInput({ ...PLAYBOOK_PRESETS[0].config, minConfidence: 30 }).valid,
    false
  );
  assert.equal(
    validatePlaybookRuleInput({
      ...PLAYBOOK_PRESETS[0].config,
      actions: { quarantineHost: false, createP1Incident: false, blockThreat: false, notifySoc: false },
    }).valid,
    false
  );
});

test('evaluateAllPlaybooks and buildPlaybookExecutionSummary work cleanly together', () => {
  const matches = evaluateAllPlaybooks(
    [baseRule, { ...baseRule, id: 'PB-2', enabled: false }],
    criticalAiThreat,
    [sampleAsset]
  );
  assert.equal(matches.length, 1);
  const summary = buildPlaybookExecutionSummary({
    ruleName: baseRule.name,
    targetHost: sampleAsset.name,
    actionsTaken: ['Host Quarantined', 'Threat Blocked', 'P1 Incident Opened'],
    aiConfidence: 94,
    aiModel: 'Behavioral Anomaly Engine',
  });
  assert.match(summary, /fin-filesrv-02\.corp/);
  assert.match(summary, /Host Quarantined/);
});
