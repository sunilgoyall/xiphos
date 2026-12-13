import type { Severity } from '../types/xiphos';

export interface GmailHeader {
  name: string;
  value: string;
}

export interface GmailMessagePayload {
  mimeType?: string;
  filename?: string;
  headers?: GmailHeader[];
  body?: {
    size?: number;
    data?: string;
    attachmentId?: string;
  };
  parts?: GmailMessagePayload[];
}

export interface GmailAttachmentMeta {
  filename: string;
  mimeType: string;
  size: number;
  attachmentId?: string;
}

export interface ParsedGmailMessage {
  id: string;
  threadId: string;
  labelIds: string[];
  snippet: string;
  internalDate: string;
  subject: string;
  from: string;
  to: string;
  replyTo: string;
  returnPath: string;
  date: string;
  authenticationResults: string;
  bodyText: string;
  attachments: GmailAttachmentMeta[];
  unread: boolean;
}

export interface GmailThreatIndicator {
  label: string;
  severity: Severity | 'Info';
  detail: string;
}

export interface GmailThreatAnalysis {
  riskScore: number;
  verdict: 'Safe' | 'Suspicious' | 'Malicious';
  severity: Severity;
  spfStatus: 'pass' | 'fail' | 'softfail' | 'unknown';
  dkimStatus: 'pass' | 'fail' | 'unknown';
  dmarcStatus: 'pass' | 'fail' | 'unknown';
  extractedUrls: string[];
  indicators: GmailThreatIndicator[];
  recommendedActions: string[];
}

const DANGEROUS_EXTENSIONS = new Set([
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.js',
  '.jse',
  '.hta',
  '.iso',
  '.img',
  '.lnk',
  '.msi',
  '.dll',
  '.docm',
  '.xlsm',
  '.pptm',
  '.jar',
]);

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.gq', '.ml', '.zip', '.mov', '.cfd', '.rest'];

const URGENT_LURE_PATTERNS: Array<{ pattern: RegExp; label: string; weight: number }> = [
  {
    pattern: /\b(verify your account|account (will be )?(suspended|locked|closed)|urgent action required)\b/i,
    label: 'Account suspension / urgent verification lure',
    weight: 18,
  },
  {
    pattern: /\b(wire transfer|urgent payment|updated bank details|gift cards?|invoice overdue|remittance)\b/i,
    label: 'Business Email Compromise (BEC) financial lure',
    weight: 20,
  },
  {
    pattern: /\b(reset your password|confirm your credentials|sign in immediately|mfa expired|2fa reset)\b/i,
    label: 'Credential harvesting language detected',
    weight: 20,
  },
  {
    pattern: /\b(bitcoin|wallet address|decrypt your files|ransom|all your files have been encrypted)\b/i,
    label: 'Ransomware / extortion language detected',
    weight: 30,
  },
];

export function decodeBase64Url(input: string): string {
  if (!input) return '';
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  if (typeof globalThis.atob === 'function') {
    const binary = globalThis.atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
  return Buffer.from(padded, 'base64').toString('utf8');
}

export function encodeBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let base64: string;
  if (typeof globalThis.btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    base64 = globalThis.btoa(binary);
  } else {
    base64 = Buffer.from(bytes).toString('base64');
  }
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function encodeMimeEmail(params: {
  to: string;
  subject: string;
  body: string;
  cc?: string;
}): string {
  const sanitizeHeader = (value: string) => value.replace(/[\r\n]+/g, ' ').trim();
  const to = sanitizeHeader(params.to);
  const subject = sanitizeHeader(params.subject);
  const cc = params.cc ? sanitizeHeader(params.cc) : '';

  const lines = [
    `To: ${to}`,
    ...(cc ? [`Cc: ${cc}`] : []),
    `Subject: ${subject}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    params.body,
  ];
  return encodeBase64Url(lines.join('\r\n'));
}

export function extractHeader(headers: GmailHeader[] | undefined, name: string): string {
  if (!headers) return '';
  const lower = name.toLowerCase();
  const found = headers.find((h) => h.name.toLowerCase() === lower);
  return found?.value?.trim() ?? '';
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractBodyText(payload: GmailMessagePayload | undefined): string {
  if (!payload) return '';
  if (payload.mimeType === 'text/plain' && payload.body?.data) {
    return decodeBase64Url(payload.body.data).trim();
  }
  if (payload.parts && payload.parts.length > 0) {
    // Prefer text/plain first
    for (const part of payload.parts) {
      if (part.mimeType === 'text/plain' && part.body?.data) {
        return decodeBase64Url(part.body.data).trim();
      }
      if (part.parts?.length) {
        const nested = extractBodyText(part);
        if (nested) return nested;
      }
    }
    // Fallback to stripped text/html
    for (const part of payload.parts) {
      if (part.mimeType === 'text/html' && part.body?.data) {
        return stripHtmlTags(decodeBase64Url(part.body.data));
      }
    }
  }
  if (payload.body?.data) {
    const raw = decodeBase64Url(payload.body.data);
    return payload.mimeType === 'text/html' ? stripHtmlTags(raw) : raw.trim();
  }
  return '';
}

export function extractAttachments(payload: GmailMessagePayload | undefined): GmailAttachmentMeta[] {
  const results: GmailAttachmentMeta[] = [];
  const walk = (node: GmailMessagePayload | undefined) => {
    if (!node) return;
    if (node.filename && node.filename.trim().length > 0) {
      results.push({
        filename: node.filename.trim(),
        mimeType: node.mimeType || 'application/octet-stream',
        size: node.body?.size ?? 0,
        attachmentId: node.body?.attachmentId,
      });
    }
    if (node.parts) {
      for (const child of node.parts) {
        walk(child);
      }
    }
  };
  walk(payload);
  return results;
}

export function extractEmailAddress(headerValue: string): string {
  const angleMatch = headerValue.match(/<([^>]+@[^>]+)>/);
  if (angleMatch) return angleMatch[1].trim().toLowerCase();
  const plainMatch = headerValue.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  return plainMatch ? plainMatch[0].toLowerCase() : '';
}

export function extractDomainFromAddress(headerValue: string): string {
  const addr = extractEmailAddress(headerValue);
  const atIdx = addr.lastIndexOf('@');
  return atIdx >= 0 ? addr.slice(atIdx + 1) : '';
}

export function extractUrlsFromText(text: string): string[] {
  if (!text) return [];
  const matches = text.match(/https?:\/\/[^\s<>"')\]}]+/gi) ?? [];
  const cleaned = matches.map((m) => m.replace(/[.,;:!?]+$/, ''));
  return Array.from(new Set(cleaned)).slice(0, 20);
}

export function parseAuthResults(authHeader: string): {
  spfStatus: 'pass' | 'fail' | 'softfail' | 'unknown';
  dkimStatus: 'pass' | 'fail' | 'unknown';
  dmarcStatus: 'pass' | 'fail' | 'unknown';
} {
  const lower = authHeader.toLowerCase();
  let spfStatus: 'pass' | 'fail' | 'softfail' | 'unknown' = 'unknown';
  if (/\bspf=pass\b/.test(lower)) spfStatus = 'pass';
  else if (/\bspf=softfail\b/.test(lower)) spfStatus = 'softfail';
  else if (/\bspf=(fail|permerror)\b/.test(lower)) spfStatus = 'fail';

  let dkimStatus: 'pass' | 'fail' | 'unknown' = 'unknown';
  if (/\bdkim=pass\b/.test(lower)) dkimStatus = 'pass';
  else if (/\bdkim=(fail|permerror)\b/.test(lower)) dkimStatus = 'fail';

  let dmarcStatus: 'pass' | 'fail' | 'unknown' = 'unknown';
  if (/\bdmarc=pass\b/.test(lower)) dmarcStatus = 'pass';
  else if (/\bdmarc=(fail|permerror)\b/.test(lower)) dmarcStatus = 'fail';

  return { spfStatus, dkimStatus, dmarcStatus };
}

export function analyzeGmailMessage(message: ParsedGmailMessage): GmailThreatAnalysis {
  let score = 0;
  const indicators: GmailThreatIndicator[] = [];
  const auth = parseAuthResults(message.authenticationResults);

  if (auth.spfStatus === 'fail') {
    score += 24;
    indicators.push({
      label: 'SPF Authentication Failed',
      severity: 'High',
      detail: 'Sending mail server is not authorized by the sender domain SPF policy.',
    });
  } else if (auth.spfStatus === 'softfail') {
    score += 12;
    indicators.push({
      label: 'SPF Softfail',
      severity: 'Medium',
      detail: 'Sender IP triggered an SPF softfail evaluation.',
    });
  }

  if (auth.dkimStatus === 'fail') {
    score += 22;
    indicators.push({
      label: 'DKIM Signature Invalid',
      severity: 'High',
      detail: 'Cryptographic DKIM signature verification failed or message was altered in transit.',
    });
  }

  if (auth.dmarcStatus === 'fail') {
    score += 26;
    indicators.push({
      label: 'DMARC Policy Failed',
      severity: 'Critical',
      detail: 'Domain alignment and DMARC policy verification failed—strong spoofing indicator.',
    });
  }

  const fromDomain = extractDomainFromAddress(message.from);
  const replyToDomain = extractDomainFromAddress(message.replyTo);
  const returnPathDomain = extractDomainFromAddress(message.returnPath);

  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    score += 22;
    indicators.push({
      label: 'Reply-To Domain Mismatch',
      severity: 'High',
      detail: `From domain (${fromDomain}) differs from Reply-To domain (${replyToDomain}), common in BEC spoofing.`,
    });
  }

  if (fromDomain && returnPathDomain && !returnPathDomain.endsWith(fromDomain) && !fromDomain.endsWith(returnPathDomain)) {
    score += 10;
    indicators.push({
      label: 'Return-Path Envelope Divergence',
      severity: 'Medium',
      detail: `Envelope Return-Path (${returnPathDomain}) does not align with visible From domain (${fromDomain}).`,
    });
  }

  // Attachment inspection
  for (const att of message.attachments) {
    const lowerName = att.filename.toLowerCase();
    const lastDot = lowerName.lastIndexOf('.');
    const ext = lastDot >= 0 ? lowerName.slice(lastDot) : '';
    const hasDoubleExtension = /\.(pdf|docx?|xlsx?|txt|jpg|png)\.(exe|scr|js|vbs|bat|ps1|hta|lnk)$/i.test(lowerName);

    if (hasDoubleExtension) {
      score += 42;
      indicators.push({
        label: `Double-Extension Executable Attachment (${att.filename})`,
        severity: 'Critical',
        detail: 'Masqueraded executable filename designed to deceive recipients into running malware.',
      });
    } else if (DANGEROUS_EXTENSIONS.has(ext)) {
      score += 32;
      indicators.push({
        label: `High-Risk Attachment (${att.filename})`,
        severity: 'High',
        detail: `Executable or macro-capable file extension (${ext}) attached to email.`,
      });
    }
  }

  // Content & URL heuristics
  const combinedText = `${message.subject}\n${message.bodyText || message.snippet}`;
  const extractedUrls = extractUrlsFromText(combinedText);

  for (const lure of URGENT_LURE_PATTERNS) {
    if (lure.pattern.test(combinedText)) {
      score += lure.weight;
      indicators.push({
        label: lure.label,
        severity: lure.weight >= 25 ? 'Critical' : 'Medium',
        detail: 'Message subject or body contains high-pressure social engineering phrasing.',
      });
    }
  }

  for (const url of extractedUrls) {
    try {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        score += 24;
        indicators.push({
          label: 'Direct IP-Literal Link',
          severity: 'High',
          detail: `Link points directly to raw IP address (${host}) instead of a registered domain.`,
        });
      }
      if (host.includes('xn--')) {
        score += 24;
        indicators.push({
          label: 'Punycode / IDN Homograph Link',
          severity: 'High',
          detail: `Embedded URL uses internationalized punycode domain (${host}).`,
        });
      }
      if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
        score += 14;
        indicators.push({
          label: 'Suspicious Top-Level Domain in Link',
          severity: 'Medium',
          detail: `Embedded link uses frequently abused TLD (${host}).`,
        });
      }
      if (parsed.protocol === 'http:' && /login|verify|account|secure|password|signin/i.test(url)) {
        score += 18;
        indicators.push({
          label: 'Unencrypted Credential Link',
          severity: 'High',
          detail: `Plain HTTP URL (${host}) references login or verification paths.`,
        });
      }
    } catch {
      // ignore malformed URL
    }
  }

  const riskScore = Math.min(100, score);
  const verdict: GmailThreatAnalysis['verdict'] =
    riskScore >= 60 ? 'Malicious' : riskScore >= 25 ? 'Suspicious' : 'Safe';
  const severity: Severity =
    riskScore >= 75 ? 'Critical' : riskScore >= 50 ? 'High' : riskScore >= 25 ? 'Medium' : 'Low';

  const recommendedActions: string[] = [];
  if (verdict === 'Malicious') {
    recommendedActions.push('Quarantine or move this message to Trash immediately and do not open links or attachments.');
    recommendedActions.push('Escalate to XIPHOS Live Threat Feed and create a SOC Incident to hunt for similar sender activity.');
    recommendedActions.push('Block the sender address using a Gmail filter and notify affected users.');
  } else if (verdict === 'Suspicious') {
    recommendedActions.push('Verify sender identity out-of-band before replying or clicking embedded URLs.');
    recommendedActions.push('Inspect extracted URLs inside XIPHOS Phishing Detection for deeper domain reputation analysis.');
  } else {
    recommendedActions.push('No high-risk email indicators detected. Standard security hygiene applies.');
  }

  return {
    riskScore,
    verdict,
    severity,
    spfStatus: auth.spfStatus,
    dkimStatus: auth.dkimStatus,
    dmarcStatus: auth.dmarcStatus,
    extractedUrls,
    indicators,
    recommendedActions,
  };
}
