/**
 * XIPHOS Shared Security Guards & Input Validators
 * Pure, dependency-free security helpers used by both the Express backend and React frontend.
 */

export type IndicatorType = 'ip' | 'domain' | 'hash';

export interface IndicatorValidationResult {
  valid: boolean;
  normalized: string;
  error?: string;
}

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const HASH_MD5_REGEX = /^[a-f0-9]{32}$/i;
const HASH_SHA1_REGEX = /^[a-f0-9]{40}$/i;
const HASH_SHA256_REGEX = /^[a-f0-9]{64}$/i;

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/**
 * Validates IPv4 or compressed/expanded IPv6 syntax without relying on Node-only modules
 * so the guard can be shared cleanly across server and browser builds.
 */
export function isValidIpAddress(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 45) return false;
  if (IPV4_REGEX.test(trimmed)) return true;
  // IPv6 check: hex groups separated by ':' with at most one '::' compression
  if (!/^[0-9a-f:]+$/i.test(trimmed)) return false;
  const doubleColons = trimmed.split('::');
  if (doubleColons.length > 2) return false;
  const parts = trimmed.split(':').filter((p) => p.length > 0);
  if (parts.length === 0 || parts.length > 8) return false;
  if (doubleColons.length === 1 && parts.length !== 8) return false;
  return parts.every((group) => /^[0-9a-f]{1,4}$/i.test(group));
}

export function isPrivateOrInternalHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '0.0.0.0' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal'
  ) {
    return true;
  }
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80') ||
    host.startsWith('::ffff:127.') ||
    host.startsWith('::ffff:10.') ||
    host.startsWith('::ffff:192.168.') ||
    host.startsWith('::ffff:169.254.')
  ) {
    return true;
  }
  return false;
}

/**
 * Strictly validates an IOC (IP, domain, or cryptographic file hash) before querying
 * third-party threat intelligence APIs, preventing SSRF, path traversal, and parameter injection.
 */
export function validateIndicator(
  type: IndicatorType,
  rawValue: string
): IndicatorValidationResult {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'Indicator value is required.' };
  }

  // Block control chars, whitespace, URL delimiters, and path traversal sequences
  if (/[\s/?#\\@%\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes('..')) {
    return {
      valid: false,
      normalized: '',
      error: 'Indicator contains disallowed characters or path delimiters.',
    };
  }

  if (type === 'ip') {
    if (!isValidIpAddress(trimmed)) {
      return {
        valid: false,
        normalized: '',
        error: 'Enter a valid IPv4 or IPv6 address (e.g., 203.0.113.10).',
      };
    }
    if (isPrivateOrInternalHost(trimmed)) {
      return {
        valid: false,
        normalized: '',
        error: 'Private, loopback, and link-local IPs cannot be queried against external threat feeds.',
      };
    }
    return { valid: true, normalized: trimmed };
  }

  if (type === 'domain') {
    const lower = trimmed.toLowerCase().replace(/\.$/, '');
    if (!DOMAIN_REGEX.test(lower)) {
      return {
        valid: false,
        normalized: '',
        error: 'Enter a valid public domain name (e.g., example.com).',
      };
    }
    if (isPrivateOrInternalHost(lower)) {
      return {
        valid: false,
        normalized: '',
        error: 'Internal or reserved domains cannot be queried against external threat feeds.',
      };
    }
    return { valid: true, normalized: lower };
  }

  // type === 'hash'
  const lower = trimmed.toLowerCase();
  if (
    !HASH_MD5_REGEX.test(lower) &&
    !HASH_SHA1_REGEX.test(lower) &&
    !HASH_SHA256_REGEX.test(lower)
  ) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a valid hexadecimal MD5 (32), SHA-1 (40), or SHA-256 (64) file hash.',
    };
  }
  return { valid: true, normalized: lower };
}

/**
 * Safely validates external reference URLs before rendering in <a href> attributes.
 * Blocks javascript:, data:, vbscript:, file:, and malformed links.
 */
export function sanitizeExternalUrl(rawUrl: string | undefined | null): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Sanitizes uploaded file names for display & logging without path traversal or control characters.
 */
export function sanitizeFileName(rawName: string | undefined | null): string {
  const base = (rawName || 'uploaded-file.bin')
    .replace(/^.*[/\\]/, '')
    .replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_')
    .trim();
  if (!base || base === '.' || base === '..') {
    return 'uploaded-file.bin';
  }
  return base.slice(0, 180);
}

export const ALLOWED_BROADCAST_TYPES = [
  'threat:created',
  'threat:updated',
  'incident:created',
  'incident:updated',
  'notification:created',
] as const;

export type AllowedBroadcastType = (typeof ALLOWED_BROADCAST_TYPES)[number];

/**
 * Verifies same-origin request headers for mutating API routes and WebSocket upgrades,
 * allowing headless/server callers without an Origin header while blocking cross-site origins.
 */
export function isAllowedRequestOrigin(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  forwardedHostHeader?: string | undefined,
  appUrl?: string | undefined
): boolean {
  if (!originHeader) return true;
  try {
    const originHost = new URL(originHeader).host.toLowerCase();
    const allowedHosts = new Set<string>();
    if (hostHeader) allowedHosts.add(hostHeader.toLowerCase().trim());
    if (forwardedHostHeader) {
      for (const h of forwardedHostHeader.split(',')) {
        const clean = h.trim().toLowerCase();
        if (clean) allowedHosts.add(clean);
      }
    }
    if (appUrl && appUrl.startsWith('http')) {
      try {
        allowedHosts.add(new URL(appUrl).host.toLowerCase());
      } catch {
        // ignore invalid APP_URL
      }
    }
    if (
      originHost === 'localhost:3000' ||
      originHost === '127.0.0.1:3000' ||
      allowedHosts.has(originHost)
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}
