import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildExecutiveSummaryData,
  computeNextScheduledRun,
  createExecutiveSummaryPdfBytes,
  type ExecutiveSummaryInput,
} from './executiveSummaryPdf';
import { createInitialDemoState } from '../data/seedData';
import { calculateSecurityHealthScore } from '../engine/mlEngine';

function buildFixtureInput(): ExecutiveSummaryInput {
  const seed = createInitialDemoState('test-owner', 'ciso@xiphos.corp');
  const healthScore = calculateSecurityHealthScore({
    threats: seed.threats,
    incidents: seed.incidents,
    vulnerabilities: seed.vulnerabilities,
    assets: seed.assets,
  });
  return {
    organizationName: 'XIPHOS Enterprise SOC',
    generatedBy: 'ciso@xiphos.corp',
    reportingPeriod: 'Last 7 Days',
    healthScore,
    threats: seed.threats,
    incidents: seed.incidents,
    vulnerabilities: seed.vulnerabilities,
    assets: seed.assets,
    malwareReports: [],
    phishingReports: [],
    networkFlows: seed.networkFlows,
  };
}

test('buildExecutiveSummaryData computes accurate counts, posture label, and recommendations', () => {
  const input = buildFixtureInput();
  const data = buildExecutiveSummaryData(input);

  assert.equal(data.reportingPeriod, 'Last 7 Days');
  assert.equal(data.severityCounts.Critical, input.threats.filter((t) => t.severity === 'Critical').length);
  assert.equal(data.severityCounts.High, input.threats.filter((t) => t.severity === 'High').length);
  assert.equal(
    data.openIncidents.length,
    input.incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length
  );
  assert.equal(data.kevVulnerabilities.length, input.vulnerabilities.filter((v) => v.kevListed).length);
  assert.ok(data.executiveNarrative.includes('XIPHOS Enterprise SOC'));
  assert.equal(data.keyRiskHighlights.length, 4);
  assert.equal(data.strategicPriorities.length, 4);
  assert.ok(['Critical Exposure', 'Elevated Risk', 'Guarded Posture', 'Strong Posture'].includes(data.postureLabel));
});

test('createExecutiveSummaryPdfBytes generates a valid multi-section PDF with AI narrative', () => {
  const input = buildFixtureInput();
  const result = createExecutiveSummaryPdfBytes(input, {
    boardHeadline: 'Elevated ransomware lateral movement requires immediate P1 containment.',
    executiveNarrative:
      'Active SOC telemetry highlights two critical threats and two CISA KEV vulnerabilities across monitored production assets.',
    keyRiskHighlights: [
      'SMB lateral movement detected on fin-filesrv-02.corp',
      'Two federal CISA KEV CVEs pending emergency patching',
    ],
    strategicPriorities: [
      'Isolate affected file server and rotate privileged credentials within 24 hours.',
      'Apply emergency vendor patches for tracked KEV vulnerabilities.',
    ],
    outlookStatement: 'Completing P1 containment and KEV patching is projected to improve posture by +30 points.',
    generatedBy: 'Gemini AI (XIPHOS Executive Layer)',
    generatedAt: '2026-12-11T22:50:00.000Z',
  });

  assert.ok(result.bytes.length > 2000, 'PDF binary should be non-trivial');
  const header = Buffer.from(result.bytes.slice(0, 5)).toString('ascii');
  assert.equal(header, '%PDF-', 'Output must begin with valid PDF signature');
  assert.match(result.filename, /^xiphos-executive-summary-last-7-days-\d{4}-\d{2}-\d{2}\.pdf$/);
  assert.ok(result.pageCount >= 1);

  const pdfText = Buffer.from(result.bytes).toString('latin1');
  assert.ok(pdfText.includes('XIPHOS'), 'PDF should embed XIPHOS branding');
  assert.ok(pdfText.includes('EXECUTIVE CYBERSECURITY SUMMARY REPORT'));
  assert.ok(pdfText.includes('Elevated ransomware lateral movement'));
});

test('computeNextScheduledRun calculates valid future timestamps for daily, weekly, and monthly cadences', () => {
  const base = new Date('2026-12-11T10:30:00.000Z'); // Friday
  assert.equal(computeNextScheduledRun('off', base), null);

  const daily = computeNextScheduledRun('daily', base);
  assert.ok(daily && new Date(daily).getTime() > base.getTime());

  const weekly = computeNextScheduledRun('weekly', base);
  assert.ok(weekly && new Date(weekly).getDay() === 1); // Monday

  const monthly = computeNextScheduledRun('monthly', base);
  assert.ok(monthly && new Date(monthly).getDate() === 1);
});
