import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isAllowedRequestOrigin,
  isPrivateOrInternalHost,
  isValidIpAddress,
  sanitizeExternalUrl,
  sanitizeFileName,
  validateIndicator,
} from './securityGuards';

test('sanitizeExternalUrl allows only clean http/https URLs and blocks javascript/data schemes', () => {
  assert.equal(
    sanitizeExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-6387'),
    'https://nvd.nist.gov/vuln/detail/CVE-2024-6387'
  );
  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeExternalUrl('JAVASCRIPT:alert(document.cookie)'), null);
  assert.equal(sanitizeExternalUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(sanitizeExternalUrl('vbscript:msgbox(1)'), null);
  assert.equal(sanitizeExternalUrl('https://user:pass@evil.example/'), null);
  assert.equal(sanitizeExternalUrl(''), null);
});

test('validateIndicator strictly validates IPs, domains, and hashes while blocking traversal and private hosts', () => {
  assert.equal(validateIndicator('ip', '203.0.113.42').valid, true);
  assert.equal(validateIndicator('ip', '127.0.0.1').valid, false);
  assert.equal(validateIndicator('ip', '169.254.169.254').valid, false);
  assert.equal(validateIndicator('ip', '10.0.0.5').valid, false);
  assert.equal(validateIndicator('ip', '203.0.113.42/../../etc/passwd').valid, false);

  assert.equal(validateIndicator('domain', 'Example.COM').valid, true);
  assert.equal(validateIndicator('domain', 'Example.COM').normalized, 'example.com');
  assert.equal(validateIndicator('domain', 'localhost').valid, false);
  assert.equal(validateIndicator('domain', 'metadata.google.internal').valid, false);
  assert.equal(validateIndicator('domain', 'evil.com?x=1').valid, false);

  const validSha256 = 'a'.repeat(64);
  assert.equal(validateIndicator('hash', validSha256).valid, true);
  assert.equal(validateIndicator('hash', 'deadbeef').valid, false);
  assert.equal(validateIndicator('hash', '../' + 'a'.repeat(61)).valid, false);
});

test('isValidIpAddress and isPrivateOrInternalHost detect valid and private addresses', () => {
  assert.equal(isValidIpAddress('8.8.8.8'), true);
  assert.equal(isValidIpAddress('2001:4860:4860::8888'), true);
  assert.equal(isValidIpAddress('999.1.1.1'), false);
  assert.equal(isPrivateOrInternalHost('192.168.1.1'), true);
  assert.equal(isPrivateOrInternalHost('8.8.8.8'), false);
});

test('sanitizeFileName strips directory traversal and control characters', () => {
  assert.equal(sanitizeFileName('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFileName('C:\\Windows\\System32\\evil.exe'), 'evil.exe');
  assert.equal(sanitizeFileName('bad\x00file<name>.pdf'), 'bad_file_name_.pdf');
  assert.equal(sanitizeFileName('..'), 'uploaded-file.bin');
});

test('isAllowedRequestOrigin permits same-origin and rejects cross-site origins', () => {
  assert.equal(isAllowedRequestOrigin('http://localhost:3000', 'localhost:3000'), true);
  assert.equal(
    isAllowedRequestOrigin('https://app.example.run.app', '127.0.0.1:3000', 'app.example.run.app'),
    true
  );
  assert.equal(
    isAllowedRequestOrigin('https://attacker.evil', 'app.example.run.app'),
    false
  );
  assert.equal(isAllowedRequestOrigin(undefined, 'localhost:3000'), true);
});
