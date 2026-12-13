import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeGmailMessage,
  decodeBase64Url,
  encodeBase64Url,
  encodeMimeEmail,
  extractAttachments,
  extractBodyText,
  extractUrlsFromText,
  type ParsedGmailMessage,
} from './gmailThreatAnalyzer';

test('base64url encode and decode round-trips UTF-8 text safely', () => {
  const original = 'XIPHOS Security Alert — Urgent review required (UTF-8 ✓)';
  const encoded = encodeBase64Url(original);
  assert.equal(/[+/=]/.test(encoded), false);
  assert.equal(decodeBase64Url(encoded), original);
});

test('encodeMimeEmail generates RFC 2822 headers and body', () => {
  const raw = encodeMimeEmail({
    to: 'soc@company.example',
    cc: 'ciso@company.example',
    subject: 'Critical Incident Dispatch',
    body: 'Suspicious activity detected on edge gateway.',
  });
  const decoded = decodeBase64Url(raw);
  assert.ok(decoded.includes('To: soc@company.example'));
  assert.ok(decoded.includes('Cc: ciso@company.example'));
  assert.ok(decoded.includes('Subject: Critical Incident Dispatch'));
  assert.ok(decoded.includes('Suspicious activity detected on edge gateway.'));
});

test('extractBodyText and extractAttachments parse multipart Gmail payloads', () => {
  const payload = {
    mimeType: 'multipart/mixed',
    parts: [
      {
        mimeType: 'text/plain',
        body: { data: encodeBase64Url('Please review https://example.com/report') },
      },
      {
        mimeType: 'application/octet-stream',
        filename: 'invoice.pdf.exe',
        body: { size: 48120, attachmentId: 'att-1' },
      },
    ],
  };

  const body = extractBodyText(payload);
  assert.equal(body, 'Please review https://example.com/report');
  assert.deepEqual(extractUrlsFromText(body), ['https://example.com/report']);

  const attachments = extractAttachments(payload);
  assert.equal(attachments.length, 1);
  assert.equal(attachments[0].filename, 'invoice.pdf.exe');
});

test('analyzeGmailMessage classifies legitimate authenticated email as Safe', () => {
  const cleanMsg: ParsedGmailMessage = {
    id: 'msg-clean',
    threadId: 'thr-1',
    labelIds: ['INBOX'],
    snippet: 'Weekly status update attached.',
    internalDate: '2026-12-12T10:00:00.000Z',
    subject: 'Weekly Engineering Sync Notes',
    from: 'Engineering Lead <lead@trustedcompany.com>',
    to: 'analyst@trustedcompany.com',
    replyTo: 'lead@trustedcompany.com',
    returnPath: '<lead@trustedcompany.com>',
    date: 'Sat, 12 Dec 2026 10:00:00 +0000',
    authenticationResults: 'mx.google.com; dkim=pass; spf=pass; dmarc=pass',
    bodyText: 'Hi team, here are the notes from our weekly architecture sync.',
    attachments: [{ filename: 'notes.pdf', mimeType: 'application/pdf', size: 12000 }],
    unread: false,
  };

  const analysis = analyzeGmailMessage(cleanMsg);
  assert.equal(analysis.verdict, 'Safe');
  assert.equal(analysis.riskScore, 0);
  assert.equal(analysis.spfStatus, 'pass');
  assert.equal(analysis.dkimStatus, 'pass');
  assert.equal(analysis.dmarcStatus, 'pass');
  assert.equal(analysis.indicators.length, 0);
});

test('analyzeGmailMessage detects spoofed phishing/malware email as Malicious', () => {
  const maliciousMsg: ParsedGmailMessage = {
    id: 'msg-phish',
    threadId: 'thr-2',
    labelIds: ['INBOX', 'UNREAD'],
    snippet: 'Urgent action required: verify your account.',
    internalDate: '2026-12-12T10:05:00.000Z',
    subject: 'Urgent action required: Account will be suspended',
    from: 'IT Security <security@trustedcompany.com>',
    to: 'victim@trustedcompany.com',
    replyTo: 'collector@evil-domain.xyz',
    returnPath: '<bounce@mail.evil-domain.xyz>',
    date: 'Sat, 12 Dec 2026 10:05:00 +0000',
    authenticationResults: 'mx.google.com; spf=fail; dkim=fail; dmarc=fail',
    bodyText:
      'Please verify your account and reset your password immediately at http://198.51.100.44/login or https://xn--paypl-3ve.xyz/verify',
    attachments: [{ filename: 'SecurityUpdate.pdf.exe', mimeType: 'application/x-msdownload', size: 94000 }],
    unread: true,
  };

  const analysis = analyzeGmailMessage(maliciousMsg);
  assert.equal(analysis.verdict, 'Malicious');
  assert.equal(analysis.severity, 'Critical');
  assert.ok(analysis.riskScore >= 85);
  assert.equal(analysis.spfStatus, 'fail');
  assert.equal(analysis.dkimStatus, 'fail');
  assert.equal(analysis.dmarcStatus, 'fail');
  assert.equal(analysis.extractedUrls.length, 2);
  assert.ok(analysis.indicators.some((i) => i.label.includes('Double-Extension')));
  assert.ok(analysis.indicators.some((i) => i.label.includes('Reply-To Domain Mismatch')));
});
