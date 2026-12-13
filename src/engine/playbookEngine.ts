import type {
  AuthorizedAsset,
  PlaybookExecutionRecord,
  PlaybookRule,
  PlaybookRuleInput,
  ThreatCategory,
  ThreatEvent,
} from '../types/xiphos';

export const PLAYBOOK_THREAT_CATEGORIES: ThreatCategory[] = [
  'Malware',
  'Ransomware',
  'Network Intrusion',
  'Unauthorized Access',
  'Data Exfiltration',
  'Behavioral Anomaly',
  'Phishing',
  'Vulnerability',
];

export interface PlaybookMatchResult {
  matched: boolean;
  rule: PlaybookRule;
  matchedAssets: AuthorizedAsset[];
  alreadyQuarantinedAssets: AuthorizedAsset[];
  assetsToQuarantine: AuthorizedAsset[];
  shouldAutoRegisterTargetHost: boolean;
  normalizedTargetHost: string;
  skipReason?: string;
}

export interface PlaybookValidationResult {
  valid: boolean;
  error?: string;
}

/**
 * Normalizes a hostname, IP address, or URL into a canonical lowercase host identifier
 * so threats targeting "https://fin-filesrv-02.corp:443/path" match registered asset "fin-filesrv-02.corp".
 */
export function normalizeHostIdentifier(raw: string | undefined | null): string {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed) return '';
  // Strip protocol if present
  const withoutProto = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  // Strip path/query/hash
  const hostAndPort = withoutProto.split(/[/?#]/)[0] ?? '';
  // Strip port (avoid stripping IPv6 colons when multiple colons exist)
  const colonCount = (hostAndPort.match(/:/g) ?? []).length;
  const hostOnly = colonCount === 1 ? hostAndPort.split(':')[0] : hostAndPort;
  return hostOnly.replace(/\.+$/, '').trim();
}

/**
 * Determines whether a registered asset corresponds to the compromised host referenced in a threat.
 */
export function matchesThreatToAsset(threat: ThreatEvent, asset: AuthorizedAsset): boolean {
  const targetHost = normalizeHostIdentifier(threat.targetAsset);
  const sourceHost = normalizeHostIdentifier(threat.sourceIp);
  const assetName = normalizeHostIdentifier(asset.name);
  const assetHost = normalizeHostIdentifier(asset.ipOrHost);

  if (targetHost) {
    if (assetName && targetHost === assetName) return true;
    if (assetHost && targetHost === assetHost) return true;
    // Match short hostname prefix against FQDN (e.g., "prod-db-01" vs "prod-db-01.corp")
    if (assetName && (targetHost.startsWith(`${assetName}.`) || assetName.startsWith(`${targetHost}.`))) {
      return true;
    }
    if (assetHost && (targetHost.startsWith(`${assetHost}.`) || assetHost.startsWith(`${targetHost}.`))) {
      return true;
    }
  }

  // Also match if a compromised internal host is the sourceIp of lateral movement / C2 beacon
  if (sourceHost && assetHost && sourceHost === assetHost) {
    return true;
  }

  return false;
}

/**
 * Returns true if the threat carries a valid AI/ML classification signal.
 */
export function isAiClassifiedThreat(threat: ThreatEvent): boolean {
  const model = (threat.mlModel ?? '').trim();
  return model.length > 0 || Boolean(threat.aiExplanation);
}

/**
 * Validates user-supplied SOC playbook rule inputs before saving.
 */
export function validatePlaybookRuleInput(input: PlaybookRuleInput): PlaybookValidationResult {
  const name = input.name.trim();
  if (name.length < 3 || name.length > 100) {
    return { valid: false, error: 'Playbook rule name must be between 3 and 100 characters.' };
  }
  if (!['Critical', 'High'].includes(input.minSeverity)) {
    return { valid: false, error: 'Minimum trigger severity must be Critical or High.' };
  }
  if (!Number.isFinite(input.minConfidence) || input.minConfidence < 50 || input.minConfidence > 100) {
    return { valid: false, error: 'Minimum AI confidence threshold must be between 50% and 100%.' };
  }
  if (
    !input.actions.quarantineHost &&
    !input.actions.createP1Incident &&
    !input.actions.blockThreat &&
    !input.actions.notifySoc
  ) {
    return { valid: false, error: 'Select at least one automated response action.' };
  }
  return { valid: true };
}

/**
 * Evaluates a single SOC playbook rule against an incoming or AI-classified threat and current asset inventory.
 */
export function evaluatePlaybookRule(
  rule: PlaybookRule,
  threat: ThreatEvent,
  assets: AuthorizedAsset[]
): PlaybookMatchResult {
  const normalizedTargetHost = normalizeHostIdentifier(threat.targetAsset);
  const emptyResult = (skipReason: string): PlaybookMatchResult => ({
    matched: false,
    rule,
    matchedAssets: [],
    alreadyQuarantinedAssets: [],
    assetsToQuarantine: [],
    shouldAutoRegisterTargetHost: false,
    normalizedTargetHost,
    skipReason,
  });

  if (!rule.enabled) {
    return emptyResult('Rule is currently paused.');
  }

  if (threat.dataState === 'DEMO' && !rule.includeDemoEvents) {
    return emptyResult('Demo/drill telemetry excluded by rule policy.');
  }

  if (!isAiClassifiedThreat(threat)) {
    return emptyResult('Threat does not carry an AI/ML classification.');
  }

  const severityMatches =
    rule.minSeverity === 'Critical'
      ? threat.severity === 'Critical'
      : threat.severity === 'Critical' || threat.severity === 'High';

  if (!severityMatches) {
    return emptyResult(`Threat severity (${threat.severity}) is below rule threshold (${rule.minSeverity}).`);
  }

  if (threat.confidence < rule.minConfidence) {
    return emptyResult(`AI confidence (${threat.confidence}%) is below threshold (${rule.minConfidence}%).`);
  }

  if (rule.categories.length > 0 && !rule.categories.includes(threat.category)) {
    return emptyResult(`Threat category (${threat.category}) does not match rule filter.`);
  }

  const matchedAssets = assets.filter((a) => matchesThreatToAsset(threat, a));
  const alreadyQuarantinedAssets = matchedAssets.filter((a) => a.quarantineStatus === 'Quarantined');
  const assetsToQuarantine = matchedAssets.filter((a) => a.quarantineStatus !== 'Quarantined');

  const isTargetHostConcrete =
    normalizedTargetHost.length >= 2 &&
    !['unknown', 'n/a', 'none', 'external', 'gmail-inbox', 'web-browser'].includes(normalizedTargetHost);

  const shouldAutoRegisterTargetHost =
    rule.actions.quarantineHost &&
    rule.autoRegisterUnknownHost &&
    matchedAssets.length === 0 &&
    isTargetHostConcrete;

  // If quarantineHost is the only action and there is neither a matched asset nor auto-registration enabled,
  // still report matched=true only if there is at least one actionable target or secondary action.
  const hasActionableWork =
    assetsToQuarantine.length > 0 ||
    shouldAutoRegisterTargetHost ||
    alreadyQuarantinedAssets.length > 0 ||
    rule.actions.createP1Incident ||
    rule.actions.blockThreat ||
    rule.actions.notifySoc;

  if (!hasActionableWork) {
    return emptyResult('No matching host asset or response action available.');
  }

  return {
    matched: true,
    rule,
    matchedAssets,
    alreadyQuarantinedAssets,
    assetsToQuarantine,
    shouldAutoRegisterTargetHost,
    normalizedTargetHost,
  };
}

/**
 * Evaluates all enabled SOC playbook rules against a threat and returns all triggered matches.
 */
export function evaluateAllPlaybooks(
  rules: PlaybookRule[],
  threat: ThreatEvent,
  assets: AuthorizedAsset[]
): PlaybookMatchResult[] {
  return rules
    .map((rule) => evaluatePlaybookRule(rule, threat, assets))
    .filter((res) => res.matched);
}

/**
 * Formats a concise human-readable execution summary for audit logs and playbook history.
 */
export function buildPlaybookExecutionSummary(record: Pick<
  PlaybookExecutionRecord,
  'ruleName' | 'targetHost' | 'actionsTaken' | 'aiConfidence' | 'aiModel'
>): string {
  const actionsText = record.actionsTaken.length > 0 ? record.actionsTaken.join(', ') : 'Evaluated';
  return `Playbook "${record.ruleName}" executed on ${record.targetHost} (${record.aiModel}, ${record.aiConfidence}% confidence): ${actionsText}.`;
}

/**
 * Recommended ready-to-activate SOC playbook templates (instantiated only when user explicitly clicks a template).
 */
export const PLAYBOOK_PRESETS: Array<{
  id: string;
  label: string;
  summary: string;
  config: PlaybookRuleInput;
}> = [
  {
    id: 'critical-ai-host-quarantine',
    label: 'Critical AI Host Quarantine',
    summary: 'Instantly isolates any compromised host upon Critical AI threat classification (>= 85% confidence), blocks the threat, and opens a P1 incident.',
    config: {
      name: 'Instant Host Quarantine on Critical AI Classification',
      description: 'Automatically isolates compromised host assets whenever XIPHOS AI engines classify a Critical threat at >= 85% confidence.',
      minSeverity: 'Critical',
      minConfidence: 85,
      categories: [],
      autoRegisterUnknownHost: true,
      includeDemoEvents: true,
      actions: {
        quarantineHost: true,
        createP1Incident: true,
        blockThreat: true,
        notifySoc: true,
      },
    },
  },
  {
    id: 'ransomware-malware-zero-tolerance',
    label: 'Ransomware & Malware Isolation',
    summary: 'Zero-tolerance host quarantine for Critical or High Malware, Ransomware, and Data Exfiltration detections (>= 80% confidence).',
    config: {
      name: 'Zero-Tolerance Ransomware & Malware Quarantine',
      description: 'Immediately isolates servers and endpoints exhibiting Critical or High ransomware, malware, or exfiltration behavior.',
      minSeverity: 'High',
      minConfidence: 80,
      categories: ['Ransomware', 'Malware', 'Data Exfiltration'],
      autoRegisterUnknownHost: true,
      includeDemoEvents: true,
      actions: {
        quarantineHost: true,
        createP1Incident: true,
        blockThreat: true,
        notifySoc: true,
      },
    },
  },
  {
    id: 'registered-assets-strict',
    label: 'Registered Assets Only (Strict)',
    summary: 'Quarantines only pre-registered authorized host assets on Critical live/analyzed AI classifications (>= 90% confidence, excludes drills).',
    config: {
      name: 'Strict Production Asset Quarantine',
      description: 'Isolates registered production hosts on high-confidence Critical live/analyzed AI classifications without auto-enrolling unknown hosts.',
      minSeverity: 'Critical',
      minConfidence: 90,
      categories: [],
      autoRegisterUnknownHost: false,
      includeDemoEvents: false,
      actions: {
        quarantineHost: true,
        createP1Incident: true,
        blockThreat: true,
        notifySoc: true,
      },
    },
  },
];
