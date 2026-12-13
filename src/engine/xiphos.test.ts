import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateSecurityHealthScore,
  evaluateMLModel,
  generateBenchmarkDataset,
  parseFeatureDataset,
} from './mlEngine';
import {
  analyzeFileStatic,
  analyzePhishingUrl,
  analyzeSecurityLogs,
  isPrivateOrRestrictedHost,
  parseAndAnalyzeNetworkFlows,
} from './analyzers';

test('ML Engine evaluates Isolation Forest, Random Forest, and Logistic Regression with valid metrics', () => {
  const dataset = generateBenchmarkDataset('CIC-IDS2017', 160);
  assert.equal(dataset.length, 160);

  for (const algo of ['IsolationForest', 'RandomForest', 'LogisticRegression', 'KMeansClustering', 'StatisticalZScore'] as const) {
    const result = evaluateMLModel(algo, dataset, 'CIC-IDS2017', 'DEMO');
    assert.ok(result.accuracy >= 0 && result.accuracy <= 1, `${algo} accuracy out of range`);
    assert.ok(result.precision >= 0 && result.precision <= 1, `${algo} precision out of range`);
    assert.ok(result.recall >= 0 && result.recall <= 1, `${algo} recall out of range`);
    assert.ok(result.f1Score >= 0 && result.f1Score <= 1, `${algo} f1 out of range`);
    const cmSum =
      result.confusionMatrix.tp +
      result.confusionMatrix.fp +
      result.confusionMatrix.tn +
      result.confusionMatrix.fn;
    assert.equal(cmSum, result.testCount);
  }
});

test('Feature CSV dataset parser produces valid labeled records', () => {
  const csv = [
    'packets_per_sec,bytes_per_sec,failed_logins,port_entropy,duration_sec,payload_entropy,label',
    '12,2400,0,0.8,3.2,3.1,0',
    '420,98000,19,5.4,0.4,7.4,1',
  ].join('\n');
  const parsed = parseFeatureDataset(csv, 'csv');
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].label, 0);
  assert.equal(parsed[1].label, 1);
  assert.equal(parsed[1].features[2], 19);
});

test('Phishing URL analyzer flags malicious typosquatting & allows clean HTTPS domains', () => {
  const malicious = analyzePhishingUrl('http://secure-login-paypal-verify.account-update.xyz/auth?token=918273');
  assert.equal(malicious.classification, 'Malicious');
  assert.ok(malicious.riskScore >= 60);
  assert.equal(malicious.metrics.hasHttps, false);

  const safe = analyzePhishingUrl('https://www.cloudflare.com/security');
  assert.equal(safe.classification, 'Safe');
  assert.ok(safe.riskScore < 28);
});

test('SSRF private host guard blocks loopback, private RFC1918, and cloud metadata IPs', () => {
  assert.equal(isPrivateOrRestrictedHost('127.0.0.1'), true);
  assert.equal(isPrivateOrRestrictedHost('169.254.169.254'), true);
  assert.equal(isPrivateOrRestrictedHost('10.0.4.12'), true);
  assert.equal(isPrivateOrRestrictedHost('192.168.1.55'), true);
  assert.equal(isPrivateOrRestrictedHost('localhost'), true);
  assert.equal(isPrivateOrRestrictedHost('example.com'), false);
});

test('Malware static analyzer detects PE masquerading and suspicious strings without execution', () => {
  const payload = Buffer.from('MZ\x90\x00CreateRemoteThread VirtualAllocEx powershell -enc abc');
  const report = analyzeFileStatic({
    fileName: 'invoice_2026.pdf',
    bytes: new Uint8Array(payload),
    sha256: 'a'.repeat(64),
    sha1: 'b'.repeat(40),
    md5: 'c'.repeat(32),
  });
  assert.equal(report.signatureMatch, false);
  assert.equal(report.riskLevel, 'Malicious');
  assert.ok(report.indicators.some((i) => i.includes('masquerading')));
});

test('Log analyzer correlates brute-force auth failures, privesc, and ransomware indicators', () => {
  const sampleLogs = [
    '2026-12-11T04:01:01Z sshd Failed password for invalid user admin from 203.0.113.45 port 51234',
    '2026-12-11T04:01:05Z sshd Failed password for invalid user root from 203.0.113.45 port 51238',
    '2026-12-11T04:01:09Z sshd Failed password for invalid user deploy from 203.0.113.45 port 51242',
    '2026-12-11T04:02:00Z sudo usermod -aG sudo temp_svc from 10.20.1.14',
    '2026-12-11T04:03:11Z edr vssadmin delete shadows /all detected on host srv-db-01',
  ].join('\n');

  const analysis = analyzeSecurityLogs(sampleLogs, 'ANALYZED');
  assert.equal(analysis.totalLines, 5);
  assert.equal(analysis.authFailureClusters.length, 1);
  assert.equal(analysis.authFailureClusters[0].ip, '203.0.113.45');
  assert.equal(analysis.privilegeEscalations, 1);
  assert.equal(analysis.ransomwareIndicators, 1);
  assert.ok(analysis.correlatedGroups.length >= 3);
});

test('Network flow parser detects C2 ports and exfiltration spikes', () => {
  const csv = [
    'timestamp,sourceIp,destIp,sourcePort,destPort,protocol,bytesIn,bytesOut,packets,durationMs',
    '2026-12-11T05:00:00Z,10.0.1.15,198.51.100.77,51002,4444,TCP,800,12000,45,300',
    '2026-12-11T05:01:00Z,10.0.1.20,93.184.216.34,51010,443,HTTPS,2400,6200000,400,1500',
    '2026-12-11T05:02:00Z,10.0.1.25,1.1.1.1,53112,53,DNS,90,140,2,25',
  ].join('\n');
  const flows = parseAndAnalyzeNetworkFlows(csv, 'csv');
  assert.equal(flows.length, 3);
  assert.equal(flows[0].suspicious, true);
  assert.equal(flows[0].severity, 'Critical');
  assert.equal(flows[1].suspicious, true);
  assert.equal(flows[2].suspicious, false);
});

test('Security Health Score decreases monotonically with active critical threats and vulnerabilities', () => {
  const healthy = calculateSecurityHealthScore({
    threats: [],
    incidents: [],
    vulnerabilities: [],
    assets: [
      {
        id: 'a1',
        ownerId: 'u1',
        name: 'prod-web',
        assetType: 'Server',
        ipOrHost: '10.0.0.10',
        osOrStack: 'Ubuntu 24.04',
        criticality: 'High',
        authorized: true,
        openVulnerabilities: 0,
        lastScannedAt: new Date().toISOString(),
      },
    ],
  });
  assert.equal(healthy.score, 100);
  assert.equal(healthy.grade, 'A');

  const degraded = calculateSecurityHealthScore({
    threats: [
      {
        id: 't1',
        ownerId: 'u1',
        title: 'Critical Intrusion',
        category: 'Network Intrusion',
        severity: 'Critical',
        dataState: 'DEMO',
        sourceIp: '198.51.100.2',
        targetAsset: 'prod-web',
        region: 'Europe',
        countryCode: 'DE',
        confidence: 95,
        status: 'Active',
        mlModel: 'Isolation Forest',
        evidenceSummary: 'Anomaly',
        timestamp: new Date().toISOString(),
      },
    ],
    incidents: [],
    vulnerabilities: [],
    assets: [],
  });
  assert.equal(degraded.score, 90);
});
