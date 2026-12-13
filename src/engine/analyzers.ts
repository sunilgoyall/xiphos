import type {
  LogAnalysisResult,
  MalwareReport,
  NetworkFlow,
  ParsedLogEntry,
  PhishingReport,
  Severity,
} from '../types/xiphos.ts';

// ---------------- SHANNON ENTROPY ----------------
export function computeStringEntropy(input: string): number {
  if (!input.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function computeByteEntropy(buffer: Uint8Array): number {
  if (!buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buffer.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

// ---------------- LEVENSHTEIN DISTANCE (TYPOSQUATTING) ----------------
export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

const PROTECTED_BRANDS = [
  'google',
  'microsoft',
  'apple',
  'amazon',
  'paypal',
  'netflix',
  'github',
  'okta',
  'cloudflare',
  'dropbox',
  'stripe',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'linkedin',
  'salesforce',
  'docusign',
];

const HIGH_RISK_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'work',
  'support',
  'loan',
  'buzz',
  'rest',
]);

const SUSPICIOUS_URL_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'account',
  'update',
  'secure',
  'banking',
  'confirm',
  'password',
  'wallet',
  'suspend',
  'unlock',
  'billing',
  'oauth',
  'sso',
];

/**
 * SSRF guard: checks whether a hostname resolves to loopback, private RFC1918,
 * or cloud metadata ranges so backend never makes unsafe outbound requests.
 */
export function isPrivateOrRestrictedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  if (
    lower === 'localhost' ||
    lower === '::1' ||
    lower === '0.0.0.0' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  const ipv4Match = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

// ---------------- PHISHING & URL ANALYZER ----------------
export function analyzePhishingUrl(
  rawInput: string,
  externalIntel: PhishingReport['externalIntel'] = []
): PhishingReport {
  const trimmed = rawInput.trim();
  const normalizedInput = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    throw new Error('Invalid URL or domain format. Provide a valid domain or http(s) URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are permitted for security analysis.');
  }

  const host = parsed.hostname.toLowerCase();
  const labels = host.split('.').filter(Boolean);
  const tld = labels[labels.length - 1] ?? '';
  const rootLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] ?? '';
  const subdomainCount = Math.max(0, labels.length - 2);
  const hasHttps = parsed.protocol === 'https:';
  const hasIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':');
  const hasPunycode = host.includes('xn--');
  const urlEntropy = computeStringEntropy(parsed.href);
  const urlLength = parsed.href.length;

  let riskScore = 0;
  const indicators: PhishingReport['indicators'] = [];

  if (!hasHttps) {
    riskScore += 18;
    indicators.push({
      label: 'Unencrypted HTTP Transport',
      severity: 'Medium',
      detail: 'URL uses plaintext HTTP rather than HTTPS/TLS.',
    });
  }

  if (hasIpHost) {
    riskScore += 32;
    indicators.push({
      label: 'Direct IP Address Host',
      severity: 'High',
      detail: `Host uses a raw IP (${host}) instead of a registered domain name.`,
    });
  }

  if (hasPunycode) {
    riskScore += 28;
    indicators.push({
      label: 'Punycode / IDN Homograph Risk',
      severity: 'High',
      detail: 'Domain contains xn-- punycode encoding frequently abused in lookalike attacks.',
    });
  }

  if (HIGH_RISK_TLDS.has(tld)) {
    riskScore += 16;
    indicators.push({
      label: `Elevated-Abuse TLD (.${tld})`,
      severity: 'Medium',
      detail: `Top-level domain .${tld} has elevated statistical correlation with phishing campaigns.`,
    });
  }

  if (subdomainCount >= 3) {
    riskScore += 18;
    indicators.push({
      label: 'Excessive Subdomain Depth',
      severity: 'High',
      detail: `${subdomainCount} subdomain levels detected, often used to mask the true registrable domain.`,
    });
  } else if (subdomainCount === 2) {
    riskScore += 8;
    indicators.push({
      label: 'Nested Subdomain Structure',
      severity: 'Low',
      detail: 'Multiple subdomain segments present; verify organizational ownership.',
    });
  }

  // Typosquatting & brand impersonation
  let typosquatTarget: string | null = null;
  for (const brand of PROTECTED_BRANDS) {
    const dist = levenshtein(rootLabel, brand);
    if (dist > 0 && dist <= 2 && rootLabel.length >= 4) {
      typosquatTarget = brand;
      riskScore += 34;
      indicators.push({
        label: `Typosquatting Near-Match ("${brand}")`,
        severity: 'Critical',
        detail: `Domain label "${rootLabel}" is edit distance ${dist} from protected brand "${brand}".`,
      });
      break;
    }
    if (host.includes(brand) && rootLabel !== brand) {
      typosquatTarget = brand;
      riskScore += 28;
      indicators.push({
        label: `Brand Impersonation in Subdomain/Label ("${brand}")`,
        severity: 'Critical',
        detail: `Brand token "${brand}" appears in "${host}" outside its authoritative registrable domain.`,
      });
      break;
    }
  }

  if (urlLength > 90) {
    riskScore += 12;
    indicators.push({
      label: 'Abnormal URL Length',
      severity: 'Medium',
      detail: `URL length is ${urlLength} characters, exceeding typical legitimate navigation paths.`,
    });
  }

  if (parsed.href.includes('@')) {
    riskScore += 25;
    indicators.push({
      label: 'Embedded "@" Credential Trick',
      severity: 'Critical',
      detail: 'URL contains "@" symbol which browsers interpret as userinfo before the real destination host.',
    });
  }

  const lowerFull = `${host}${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_URL_KEYWORDS.filter((kw) => lowerFull.includes(kw));
  if (matchedKeywords.length >= 2) {
    riskScore += 18;
    indicators.push({
      label: 'Credential-Harvesting URL Keywords',
      severity: 'High',
      detail: `Multiple sensitive lure terms found: ${matchedKeywords.slice(0, 5).join(', ')}.`,
    });
  } else if (matchedKeywords.length === 1 && (HIGH_RISK_TLDS.has(tld) || !hasHttps || typosquatTarget)) {
    riskScore += 10;
    indicators.push({
      label: 'Sensitive Authentication Keyword',
      severity: 'Medium',
      detail: `Contains "${matchedKeywords[0]}" paired with suspicious domain attributes.`,
    });
  }

  if (urlEntropy > 4.65) {
    riskScore += 10;
    indicators.push({
      label: 'High URL Entropy',
      severity: 'Medium',
      detail: `Shannon entropy ${urlEntropy} bits suggests obfuscated tracking tokens or randomized phishing paths.`,
    });
  }

  const dashCount = (host.match(/-/g) ?? []).length;
  if (dashCount >= 3) {
    riskScore += 14;
    indicators.push({
      label: 'Hyphen-Stuffed Hostname',
      severity: 'Medium',
      detail: `Hostname contains ${dashCount} hyphens, common in generated phishing domains.`,
    });
  }

  const clampedScore = Math.min(100, Math.max(0, riskScore));
  const classification: PhishingReport['classification'] =
    clampedScore >= 60 ? 'Malicious' : clampedScore >= 28 ? 'Suspicious' : 'Safe';

  if (indicators.length === 0) {
    indicators.push({
      label: 'No Structural Phishing Indicators Detected',
      severity: 'Info',
      detail: 'HTTPS enabled, clean domain hierarchy, and no brand impersonation patterns detected.',
    });
  }

  const recommendedActions =
    classification === 'Malicious'
      ? [
          'Block domain and associated IP infrastructure at DNS resolver and secure web gateway.',
          'Search email gateway and proxy logs for any users who clicked or received this URL.',
          'Revoke active sessions and enforce MFA reset for any affected credentials.',
          'Submit indicator to internal threat intelligence blocklist.',
        ]
      : classification === 'Suspicious'
        ? [
            'Do not enter credentials or download payloads from this domain.',
            'Verify domain registration and SSL certificate issuer out-of-band before trusting.',
            'Place URL under proxy monitoring and alert SOC if internal traffic targets this host.',
          ]
        : [
            'No immediate blocking required based on static structural inspection.',
            'Continue standard TLS certificate and browser isolation hygiene.',
          ];

  return {
    id: `PHISH-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    inputUrl: parsed.href,
    normalizedDomain: host,
    protocol: parsed.protocol.replace(':', '').toUpperCase(),
    riskScore: clampedScore,
    classification,
    indicators,
    metrics: {
      urlLength,
      subdomainCount,
      entropy: urlEntropy,
      hasHttps,
      hasIpHost,
      hasPunycode,
      typosquatTarget,
      redirectCheck: isPrivateOrRestrictedHost(host)
        ? 'Blocked (Restricted private/loopback target)'
        : 'Passive static inspection only (browser navigation prevented)',
    },
    explanation:
      classification === 'Malicious'
        ? `Static URL intelligence classified ${host} as Malicious (${clampedScore}/100) due to ${indicators.length} high-confidence structural phishing indicators.`
        : classification === 'Suspicious'
          ? `${host} scored ${clampedScore}/100 (Suspicious). Manual verification is advised prior to allowing corporate access.`
          : `${host} scored ${clampedScore}/100 (Safe) with no structural phishing or typosquatting anomalies detected.`,
    recommendedActions,
    externalIntel,
    analyzedAt: new Date().toISOString(),
    dataState: 'ANALYZED',
  };
}

// ---------------- MALWARE STATIC ANALYZER (PASSIVE BYTE INSPECTION ONLY) ----------------
export function detectMagicFileType(bytes: Uint8Array): { type: string; expectedExts: string[] } {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { type: 'Windows PE Executable (EXE/DLL)', expectedExts: ['exe', 'dll', 'sys', 'scr'] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { type: 'PDF Document', expectedExts: ['pdf'] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { type: 'ZIP Archive / Office OpenXML (DOCX/XLSX/ZIP)', expectedExts: ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk'] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return { type: 'Linux ELF Binary', expectedExts: ['elf', 'so', 'bin', 'out'] };
  }
  if (bytes.length >= 8 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) {
    return { type: 'Legacy MS Office Compound Binary (OLE2)', expectedExts: ['doc', 'xls', 'ppt', 'msi'] };
  }
  return { type: 'Plaintext / Unclassified Binary', expectedExts: ['txt', 'csv', 'json', 'log', 'ps1', 'js', 'sh', 'py'] };
}

const SUSPICIOUS_BYTE_PATTERNS: { pattern: RegExp; label: string; weight: number }[] = [
  { pattern: /CreateRemoteThread|VirtualAllocEx|WriteProcessMemory/i, label: 'Process injection Win32 API string', weight: 28 },
  { pattern: /powershell\s+.*(-enc|-encodedcommand|bypass|hidden)/i, label: 'Obfuscated PowerShell execution command', weight: 30 },
  { pattern: /vssadmin\s+delete\s+shadows|wbadmin\s+delete/i, label: 'Ransomware shadow-copy deletion command', weight: 40 },
  { pattern: /\/JavaScript|\/OpenAction|\/Launch\s/i, label: 'Embedded PDF auto-execution / JavaScript trigger', weight: 24 },
  { pattern: /AutoOpen|Document_Open|Shell\(|WScript\.Shell/i, label: 'Macro auto-execution / script host indicator', weight: 26 },
  { pattern: /HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i, label: 'Windows Registry Run-key persistence reference', weight: 22 },
  { pattern: /cmd\.exe\s+\/c|\/bin\/sh\s+-c|bash\s+-i/i, label: 'Command shell invocation string', weight: 18 },
  { pattern: /mimikatz|lsass\.exe|sekurlsa/i, label: 'Credential dumping tool indicator', weight: 38 },
  { pattern: /EICAR-STANDARD-ANTIVIRUS-TEST-FILE/i, label: 'EICAR standard antivirus test signature', weight: 45 },
];

export function analyzeFileStatic(params: {
  fileName: string;
  bytes: Uint8Array;
  sha256: string;
  sha1: string;
  md5: string;
  virusTotal?: MalwareReport['virusTotal'];
}): MalwareReport {
  const { fileName, bytes, sha256, sha1, md5 } = params;
  const ext = (fileName.split('.').pop() ?? '').toLowerCase();
  const magic = detectMagicFileType(bytes);
  const signatureMatch = magic.expectedExts.includes(ext) || ext === '';
  const entropy = computeByteEntropy(bytes);

  // Extract printable ASCII strings passively (never execute)
  const sampleLimit = Math.min(bytes.length, 256 * 1024);
  let asciiSample = '';
  for (let i = 0; i < sampleLimit; i++) {
    const b = bytes[i];
    asciiSample += b >= 32 && b <= 126 ? String.fromCharCode(b) : ' ';
  }

  let riskScore = 0;
  const indicators: string[] = [];
  const suspiciousStrings: string[] = [];

  if (!signatureMatch) {
    riskScore += 26;
    indicators.push(
      `File extension masquerading: declared ".${ext}" does not match magic header (${magic.type}).`
    );
  }

  if (entropy >= 7.2 && !['zip', 'docx', 'xlsx', 'pptx', 'pdf'].includes(ext)) {
    riskScore += 24;
    indicators.push(`High byte entropy (${entropy} / 8.0) consistent with packed or encrypted payload.`);
  } else if (entropy >= 7.75) {
    riskScore += 14;
    indicators.push(`Very high byte entropy (${entropy} / 8.0); inspect for encrypted archive contents.`);
  }

  if (['exe', 'dll', 'scr', 'bat', 'ps1', 'vbs'].includes(ext)) {
    riskScore += 12;
    indicators.push(`Executable or active script file type (.${ext}) requires strict execution policy.`);
  }

  for (const rule of SUSPICIOUS_BYTE_PATTERNS) {
    const match = asciiSample.match(rule.pattern);
    if (match) {
      riskScore += rule.weight;
      indicators.push(rule.label);
      suspiciousStrings.push(match[0].slice(0, 80));
    }
  }

  const vt = params.virusTotal ?? {
    configured: false,
    status: 'Not configured (set VIRUSTOTAL_API_KEY in server environment to enable live hash lookup)',
  };

  if (vt.configured && (vt.maliciousCount ?? 0) > 0) {
    riskScore = Math.max(riskScore, Math.min(100, 65 + (vt.maliciousCount ?? 0) * 3));
    indicators.push(`VirusTotal flagged by ${vt.maliciousCount} security vendors.`);
  }

  const clampedScore = Math.min(100, riskScore);
  const riskLevel: MalwareReport['riskLevel'] =
    clampedScore >= 65
      ? 'Malicious'
      : clampedScore >= 32
        ? 'Suspicious'
        : clampedScore >= 12
          ? 'Low'
          : 'Safe';

  if (indicators.length === 0) {
    indicators.push('No static malware signatures, masquerading headers, or suspicious API patterns found.');
  }

  const recommendedActions =
    riskLevel === 'Malicious'
      ? [
          'Quarantine file immediately and block SHA-256 hash across EDR endpoints.',
          'Never execute file or open macros outside an air-gapped detonation sandbox.',
          'Hunt for SHA-256 hash and related indicators across mail and endpoint telemetry.',
        ]
      : riskLevel === 'Suspicious'
        ? [
            'Submit SHA-256 hash to threat intelligence reputation feeds prior to release.',
            'Verify digital signature and provenance with the file sender.',
            'Restrict execution via application allowlisting.',
          ]
        : [
            'Static signature and entropy inspection passed without high-risk indicators.',
            'Maintain standard endpoint antivirus scanning before opening untrusted documents.',
          ];

  return {
    id: `MAL-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    fileName,
    declaredExtension: ext || 'none',
    detectedType: magic.type,
    signatureMatch,
    fileSizeBytes: bytes.length,
    sha256,
    sha1,
    md5,
    entropy,
    riskScore: clampedScore,
    riskLevel,
    indicators,
    suspiciousStrings,
    recommendedActions,
    virusTotal: vt,
    analyzedAt: new Date().toISOString(),
    dataState: 'ANALYZED',
  };
}

// ---------------- SECURITY LOG PARSER & BEHAVIORAL ANALYZER ----------------
const IPV4_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

export function analyzeSecurityLogs(rawContent: string, dataState: 'ANALYZED' | 'DEMO' = 'ANALYZED'): LogAnalysisResult {
  const trimmed = rawContent.trim();
  const entries: ParsedLogEntry[] = [];
  const authFailuresByIp = new Map<string, { count: number; users: Set<string> }>();
  let privilegeEscalations = 0;
  let ransomwareIndicators = 0;

  let rawLines: { message: string; source?: string; timestamp?: string; ip?: string; user?: string }[] = [];

  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      rawLines = arr.map((o: Record<string, unknown>) => ({
        message: String(o.message ?? o.msg ?? o.event ?? JSON.stringify(o)),
        source: String(o.source ?? o.service ?? o.host ?? 'json-log'),
        timestamp: String(o.timestamp ?? o.time ?? new Date().toISOString()),
        ip: o.ip ? String(o.ip) : o.sourceIp ? String(o.sourceIp) : undefined,
        user: o.user ? String(o.user) : undefined,
      }));
    } catch {
      rawLines = trimmed.split(/\r?\n/).filter(Boolean).map((line) => ({ message: line }));
    }
  } else {
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    // Check if CSV with header
    if (lines.length > 1 && lines[0].includes(',') && /timestamp|message|source|ip/i.test(lines[0])) {
      const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
      for (let i = 1; i < lines.length; i++) {
        const cols = lines[i].split(',').map((c) => c.trim());
        const get = (k: string[]) => {
          const idx = headers.findIndex((h) => k.includes(h));
          return idx >= 0 ? cols[idx] : undefined;
        };
        rawLines.push({
          timestamp: get(['timestamp', 'time', 'date']) ?? new Date().toISOString(),
          source: get(['source', 'service', 'host']) ?? 'csv-log',
          ip: get(['ip', 'source_ip', 'src_ip', 'client_ip']),
          user: get(['user', 'username', 'account']),
          message: get(['message', 'event', 'details']) ?? lines[i],
        });
      }
    } else {
      rawLines = lines.map((line) => ({ message: line }));
    }
  }

  rawLines.slice(0, 500).forEach((item, idx) => {
    const msg = item.message;
    const ip = item.ip ?? msg.match(IPV4_REGEX)?.[0] ?? '0.0.0.0';
    const userMatch = msg.match(/(?:for invalid user|for user|user=|USER=)\s*([a-zA-Z0-9._-]+)/i);
    const user = item.user ?? userMatch?.[1];
    const sourceMatch = msg.match(/\b(sshd|sudo|kernel|nginx|apache|firewall|auditd|auth|edr|vpn)\b/i);
    const source = item.source ?? sourceMatch?.[1] ?? 'syslog';

    let severity: ParsedLogEntry['severity'] = 'Info';
    let status: ParsedLogEntry['status'] = 'Normal';
    let category = 'System Activity';
    let eventType = 'Log Event';

    if (/failed password|authentication failure|invalid user|401 unauthorized|login failed/i.test(msg)) {
      severity = 'Medium';
      status = 'Suspicious';
      category = 'Authentication Failure';
      eventType = 'Failed Login';
      const rec = authFailuresByIp.get(ip) ?? { count: 0, users: new Set<string>() };
      rec.count++;
      if (user) rec.users.add(user);
      authFailuresByIp.set(ip, rec);
    } else if (/sudo.*root|privilege escalation|chmod\s+\+s|usermod\s+-aG\s+(sudo|wheel)|SeDebugPrivilege|NT AUTHORITY\\SYSTEM/i.test(msg)) {
      severity = 'High';
      status = 'Suspicious';
      category = 'Privilege Escalation';
      eventType = 'Privilege Change';
      privilegeEscalations++;
    } else if (/vssadmin|shadow copy|\.locked|\.encrypted|ransom|mass file rename|cipher \/w/i.test(msg)) {
      severity = 'Critical';
      status = 'Suspicious';
      category = 'Ransomware Indicator';
      eventType = 'Ransomware Behavior';
      ransomwareIndicators++;
    } else if (/sql injection|union select|\.\.\/\.\.\/|<script>|nmap|port scan|blocked by waf|denied/i.test(msg)) {
      severity = 'High';
      status = /blocked|denied/i.test(msg) ? 'Blocked' : 'Suspicious';
      category = 'Intrusion Attempt';
      eventType = 'Attack Signature';
    } else if (/error|critical|alert|panic/i.test(msg)) {
      severity = 'Low';
      eventType = 'System Error';
    }

    entries.push({
      id: `LOG-${idx + 1}`,
      timestamp: item.timestamp ?? new Date(Date.now() - (rawLines.length - idx) * 1000).toISOString(),
      source,
      eventType,
      severity,
      ipAddress: ip,
      user,
      status,
      category,
      rawMessage: msg.slice(0, 400),
      dataState,
    });
  });

  // Escalate repeated auth failures (>= 3 from same IP) to High
  const authFailureClusters: LogAnalysisResult['authFailureClusters'] = [];
  for (const [ip, data] of authFailuresByIp.entries()) {
    if (data.count >= 3) {
      authFailureClusters.push({ ip, count: data.count, targetUsers: Array.from(data.users) });
      entries.forEach((e) => {
        if (e.ipAddress === ip && e.category === 'Authentication Failure') {
          e.severity = data.count >= 5 ? 'Critical' : 'High';
        }
      });
    }
  }

  const correlatedGroups: LogAnalysisResult['correlatedGroups'] = [];
  for (const cluster of authFailureClusters) {
    correlatedGroups.push({
      id: `GRP-AUTH-${cluster.ip}`,
      title: `Credential Brute-Force Pattern from ${cluster.ip}`,
      severity: cluster.count >= 5 ? 'Critical' : 'High',
      eventCount: cluster.count,
      sourceIps: [cluster.ip],
      summary: `${cluster.count} repeated authentication failures targeting ${cluster.targetUsers.join(', ') || 'system accounts'}.`,
    });
  }
  if (privilegeEscalations > 0) {
    correlatedGroups.push({
      id: 'GRP-PRIVESC',
      title: 'Unexpected Privilege Escalation Events',
      severity: 'High',
      eventCount: privilegeEscalations,
      sourceIps: Array.from(new Set(entries.filter((e) => e.category === 'Privilege Escalation').map((e) => e.ipAddress))),
      summary: `${privilegeEscalations} event(s) indicate elevated root/system permission changes requiring audit verification.`,
    });
  }
  if (ransomwareIndicators > 0) {
    correlatedGroups.push({
      id: 'GRP-RANSOM',
      title: 'Potential Ransomware Behavioral Indicators',
      severity: 'Critical',
      eventCount: ransomwareIndicators,
      sourceIps: Array.from(new Set(entries.filter((e) => e.category === 'Ransomware Indicator').map((e) => e.ipAddress))),
      summary: `${ransomwareIndicators} high-severity indicator(s) associated with shadow-copy tampering or mass encryption.`,
    });
  }

  return {
    totalLines: entries.length,
    suspiciousCount: entries.filter((e) => e.status === 'Suspicious').length,
    authFailureClusters,
    privilegeEscalations,
    ransomwareIndicators,
    correlatedGroups,
    entries,
    dataState,
  };
}

// ---------------- NETWORK FLOW PARSER & SUSPICIOUS TRAFFIC DETECTOR ----------------
const HIGH_RISK_PORTS = new Set([4444, 1337, 31337, 6667, 5555, 445, 3389, 23, 5900]);

export function parseAndAnalyzeNetworkFlows(
  rawText: string,
  format: 'csv' | 'json' | 'zeek' | 'suricata'
): NetworkFlow[] {
  const flows: NetworkFlow[] = [];
  const rows: Record<string, unknown>[] = [];

  if (format === 'json' || format === 'suricata') {
    const trimmed = rawText.trim();
    if (trimmed.startsWith('[')) {
      rows.push(...JSON.parse(trimmed));
    } else {
      // NDJSON (Suricata EVE / Zeek JSON)
      for (const line of trimmed.split(/\r?\n/).filter(Boolean)) {
        try {
          rows.push(JSON.parse(line));
        } catch {
          // skip malformed line
        }
      }
    }
  } else {
    const lines = rawText.trim().split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#'));
    if (lines.length >= 2) {
      const delimiter = format === 'zeek' && lines[0].includes('\t') ? '\t' : ',';
      const headers = lines[0].split(delimiter).map((h) => h.trim().toLowerCase());
      for (let i = 1; i < lines.length; i++) {
        const cols = lines[i].split(delimiter).map((c) => c.trim());
        const obj: Record<string, unknown> = {};
        headers.forEach((h, idx) => {
          obj[h] = cols[idx];
        });
        rows.push(obj);
      }
    }
  }

  const destPortCountBySource = new Map<string, Set<number>>();

  rows.slice(0, 300).forEach((r, idx) => {
    const sourceIp = String(r.sourceIp ?? r.sourceip ?? r.src_ip ?? r['id.orig_h'] ?? r.source ?? '10.0.0.1');
    const destIp = String(r.destIp ?? r.destip ?? r.dest_ip ?? r['id.resp_h'] ?? r.destination ?? '192.168.1.1');
    const sourcePort = Number(r.sourcePort ?? r.sourceport ?? r.src_port ?? r['id.orig_p'] ?? 52000) || 52000;
    const destPort = Number(r.destPort ?? r.destport ?? r.dest_port ?? r['id.resp_p'] ?? r.port ?? 443) || 443;
    const rawProto = String(r.protocol ?? r.proto ?? 'TCP').toUpperCase();
    const protocol = (['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'SMB', 'ICMP'].includes(rawProto)
      ? rawProto
      : destPort === 443
        ? 'HTTPS'
        : destPort === 80
          ? 'HTTP'
          : destPort === 53
            ? 'DNS'
            : destPort === 22
              ? 'SSH'
              : destPort === 445
                ? 'SMB'
                : 'TCP') as NetworkFlow['protocol'];
    const bytesIn = Number(r.bytesIn ?? r.bytesin ?? r.orig_bytes ?? r.bytes_toserver ?? 1200) || 0;
    const bytesOut = Number(r.bytesOut ?? r.bytesout ?? r.resp_bytes ?? r.bytes_toclient ?? 800) || 0;
    const packets = Number(r.packets ?? r.orig_pkts ?? 12) || 1;
    const durationMs = Number(r.durationMs ?? r.durationms ?? r.duration ?? 240) || 100;

    const portSet = destPortCountBySource.get(sourceIp) ?? new Set<number>();
    portSet.add(destPort);
    destPortCountBySource.set(sourceIp, portSet);

    let suspicious = false;
    let severity: NetworkFlow['severity'] = 'Normal';
    let reason: string | undefined;

    if (HIGH_RISK_PORTS.has(destPort)) {
      suspicious = true;
      severity = destPort === 4444 || destPort === 1337 || destPort === 31337 ? 'Critical' : 'High';
      reason = `Connection to sensitive or commonly abused port ${destPort}/${protocol}`;
    } else if (bytesOut > 5_000_000) {
      suspicious = true;
      severity = 'High';
      reason = `Large outbound data transfer (${(bytesOut / 1_000_000).toFixed(1)} MB) suggesting possible exfiltration`;
    } else if (packets > 2500 && durationMs < 2000) {
      suspicious = true;
      severity = 'Critical';
      reason = `High packet burst (${packets} packets in ${durationMs}ms) indicative of DoS/SYN flood`;
    }

    flows.push({
      id: `FLOW-${Date.now()}-${idx + 1}`,
      timestamp: String(r.timestamp ?? r.ts ?? new Date().toISOString()),
      sourceIp,
      destIp,
      sourcePort,
      destPort,
      protocol,
      bytesIn,
      bytesOut,
      packets,
      durationMs,
      sourceFormat:
        format === 'zeek'
          ? 'Zeek'
          : format === 'suricata'
            ? 'Suricata'
            : format === 'json'
              ? 'PCAP-JSON'
              : 'CSV',
      dataState: 'ANALYZED',
      suspicious,
      severity,
      reason,
    });
  });

  // Flag port scanning sources hitting >= 5 distinct destination ports
  for (const flow of flows) {
    const distinctPorts = destPortCountBySource.get(flow.sourceIp)?.size ?? 0;
    if (distinctPorts >= 5 && !flow.suspicious) {
      flow.suspicious = true;
      flow.severity = 'High';
      flow.reason = `Horizontal/vertical port scan behavior (${distinctPorts} distinct destination ports)`;
    }
  }

  return flows;
}
