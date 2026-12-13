export type DataState = 'LIVE' | 'ANALYZED' | 'DEMO';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type UserRole = 'Administrator' | 'Security Analyst' | 'Viewer';

export type ThreatCategory =
  | 'Network Intrusion'
  | 'Malware'
  | 'Phishing'
  | 'Unauthorized Access'
  | 'Ransomware'
  | 'Data Exfiltration'
  | 'Behavioral Anomaly'
  | 'Vulnerability';

export type ThreatStatus = 'Active' | 'Blocked' | 'Investigating' | 'Mitigated' | 'False Positive';

export type IncidentStatus =
  | 'New'
  | 'Investigating'
  | 'Confirmed'
  | 'Mitigating'
  | 'Resolved'
  | 'False Positive';

export type IncidentPriority = 'P1' | 'P2' | 'P3' | 'P4';

export type AssetType = 'Server' | 'Computer' | 'Application' | 'Network Device' | 'Domain';

export type NavSection =
  | 'overview'
  | 'live-monitor'
  | 'ai-detection'
  | 'network'
  | 'malware'
  | 'phishing'
  | 'gmail'
  | 'vulnerabilities'
  | 'logs'
  | 'threat-intel'
  | 'incidents'
  | 'playbooks'
  | 'threat-hunting'
  | 'assets'
  | 'ai-assistant'
  | 'reports'
  | 'notifications'
  | 'settings';

export interface UserProfile {
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
  department?: string;
  isDemo?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface ThreatEvent {
  id: string;
  ownerId: string;
  title: string;
  category: ThreatCategory;
  severity: Severity;
  dataState: DataState;
  sourceIp: string;
  targetAsset: string;
  region: string;
  countryCode: string;
  confidence: number;
  status: ThreatStatus;
  mlModel: string;
  evidenceSummary: string;
  aiExplanation?: AIThreatExplanation;
  quarantinedAssetName?: string;
  triggeredPlaybookName?: string;
  timestamp: string;
}

export interface AIThreatExplanation {
  whatHappened: string;
  whySuspicious: string;
  threatType: string;
  severityAssessment: string;
  supportingEvidence: string[];
  recommendedActions: string[];
  generatedBy: string;
  disclaimer: string;
  generatedAt: string;
}

export interface IncidentNote {
  id: string;
  author: string;
  content: string;
  timestamp: string;
}

export interface SecurityIncident {
  id: string;
  ownerId: string;
  title: string;
  description: string;
  severity: Severity;
  priority: IncidentPriority;
  status: IncidentStatus;
  assignee: string;
  sourceThreatId?: string;
  dataState: DataState;
  notes: IncidentNote[];
  recommendedActions: string[];
  containmentStatus?: string;
  createdAt: string;
  updatedAt: string;
}

export type AssetQuarantineStatus = 'Online' | 'Quarantined';

export interface AuthorizedAsset {
  id: string;
  ownerId: string;
  name: string;
  assetType: AssetType;
  ipOrHost: string;
  osOrStack: string;
  criticality: Severity;
  authorized: boolean;
  openVulnerabilities: number;
  lastScannedAt: string;
  quarantineStatus?: AssetQuarantineStatus;
  quarantinedAt?: string;
  quarantineReason?: string;
  quarantinedByRuleId?: string;
  quarantinedByRuleName?: string;
  quarantinedByThreatId?: string;
}

export interface AlertNotification {
  id: string;
  ownerId: string;
  title: string;
  message: string;
  severity: Severity;
  category: string;
  read: boolean;
  createdAt: string;
}

export interface AuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  action: string;
  target: string;
  outcome: 'Success' | 'Denied' | 'Warning';
  details: string;
  createdAt: string;
}

export interface PlatformSettings {
  ownerId: string;
  organizationName: string;
  anomalyThreshold: number;
  retentionDays: number;
  emailAlertsEnabled: boolean;
  alertEmail: string;
  updatedAt: string;
}

export interface NetworkFlow {
  id: string;
  timestamp: string;
  sourceIp: string;
  destIp: string;
  sourcePort: number;
  destPort: number;
  protocol: 'TCP' | 'UDP' | 'HTTP' | 'HTTPS' | 'DNS' | 'SSH' | 'SMB' | 'ICMP';
  bytesIn: number;
  bytesOut: number;
  packets: number;
  durationMs: number;
  sourceFormat: 'Zeek' | 'Suricata' | 'PCAP-JSON' | 'CSV' | 'Telemetry';
  dataState: DataState;
  suspicious: boolean;
  severity: Severity | 'Normal';
  reason?: string;
}

export interface MalwareReport {
  id: string;
  fileName: string;
  declaredExtension: string;
  detectedType: string;
  signatureMatch: boolean;
  fileSizeBytes: number;
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
  riskScore: number;
  riskLevel: 'Safe' | 'Low' | 'Suspicious' | 'Malicious';
  indicators: string[];
  suspiciousStrings: string[];
  recommendedActions: string[];
  virusTotal: {
    configured: boolean;
    status: string;
    maliciousCount?: number;
    suspiciousCount?: number;
    harmlessCount?: number;
    permalink?: string;
  };
  aiSummary?: string;
  analyzedAt: string;
  dataState: DataState;
}

export interface PhishingReport {
  id: string;
  inputUrl: string;
  normalizedDomain: string;
  protocol: string;
  riskScore: number;
  classification: 'Safe' | 'Suspicious' | 'Malicious';
  indicators: {
    label: string;
    severity: Severity | 'Info';
    detail: string;
  }[];
  metrics: {
    urlLength: number;
    subdomainCount: number;
    entropy: number;
    hasHttps: boolean;
    hasIpHost: boolean;
    hasPunycode: boolean;
    typosquatTarget: string | null;
    redirectCheck: string;
  };
  explanation: string;
  recommendedActions: string[];
  externalIntel: {
    source: string;
    configured: boolean;
    verdict: string;
  }[];
  analyzedAt: string;
  dataState: DataState;
}

export interface VulnerabilityRecord {
  id: string;
  cveId: string;
  description: string;
  severity: Severity;
  cvssScore: number;
  cvssVector?: string;
  affectedSoftware: string;
  assetName?: string;
  publishedDate: string;
  kevListed: boolean;
  remediation: string;
  references: string[];
  source: string;
  dataState: DataState;
}

export interface ParsedLogEntry {
  id: string;
  timestamp: string;
  source: string;
  eventType: string;
  severity: Severity | 'Info';
  ipAddress: string;
  user?: string;
  status: 'Suspicious' | 'Normal' | 'Blocked';
  category: string;
  rawMessage: string;
  dataState: DataState;
}

export interface LogAnalysisResult {
  totalLines: number;
  suspiciousCount: number;
  authFailureClusters: { ip: string; count: number; targetUsers: string[] }[];
  privilegeEscalations: number;
  ransomwareIndicators: number;
  correlatedGroups: {
    id: string;
    title: string;
    severity: Severity;
    eventCount: number;
    sourceIps: string[];
    summary: string;
  }[];
  entries: ParsedLogEntry[];
  dataState: DataState;
}

export interface HealthScoreBreakdown {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  factors: {
    label: string;
    impact: number;
    status: 'Healthy' | 'Warning' | 'Critical';
    detail: string;
  }[];
}

export interface MLModelEvaluation {
  modelName: string;
  algorithm: 'IsolationForest' | 'RandomForest' | 'LogisticRegression' | 'KMeansClustering' | 'StatisticalZScore';
  datasetName: string;
  dataState: DataState;
  sampleCount: number;
  trainCount: number;
  testCount: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  confusionMatrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
  flaggedAnomalies: {
    recordId: string;
    score: number;
    label: 'Malicious' | 'Benign';
    predicted: 'Malicious' | 'Benign';
    summary: string;
  }[];
  evaluatedAt: string;
}

export interface IntegrationStatus {
  id: string;
  name: string;
  category: string;
  configured: boolean;
  mode: 'LIVE' | 'UNCONFIGURED' | 'PUBLIC_API';
  description: string;
  envVar?: string;
}

export type WebhookProvider = 'slack';

export interface WebhookChannelConfig {
  id: string;
  provider: WebhookProvider;
  label: string;
  endpointUrl: string;
  enabled: boolean;
  minSeverity: 'Critical' | 'High';
  includeDemoEvents: boolean;
  createdAt: string;
  lastDeliveredAt?: string;
  lastStatus?: 'Delivered' | 'Failed';
}

export interface WebhookAlertPayload {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  sourceIp: string;
  targetAsset: string;
  dataState: DataState;
  confidence: number;
  evidenceSummary: string;
  organizationName: string;
  timestamp: string;
}

export interface WebhookDeliveryLog {
  id: string;
  webhookId: string;
  provider: WebhookProvider;
  channelLabel: string;
  maskedTarget: string;
  alertTitle: string;
  severity: Severity;
  outcome: 'Delivered' | 'Failed';
  httpStatus?: number;
  latencyMs: number;
  message: string;
  timestamp: string;
}

export interface PlaybookActionsConfig {
  quarantineHost: boolean;
  createP1Incident: boolean;
  blockThreat: boolean;
  notifySoc: boolean;
}

export interface PlaybookRuleInput {
  name: string;
  description: string;
  minSeverity: 'Critical' | 'High';
  minConfidence: number;
  categories: ThreatCategory[];
  autoRegisterUnknownHost: boolean;
  includeDemoEvents: boolean;
  actions: PlaybookActionsConfig;
}

export interface PlaybookRule extends PlaybookRuleInput {
  id: string;
  enabled: boolean;
  triggerCount: number;
  lastTriggeredAt?: string;
  createdAt: string;
}

export interface PlaybookExecutionRecord {
  id: string;
  ruleId: string;
  ruleName: string;
  threatId: string;
  threatTitle: string;
  severity: Severity;
  aiModel: string;
  aiConfidence: number;
  targetHost: string;
  quarantinedAssetId?: string;
  quarantinedAssetName?: string;
  incidentId?: string;
  actionsTaken: string[];
  outcome: 'Executed' | 'Already Quarantined' | 'Skipped';
  summary: string;
  timestamp: string;
}


