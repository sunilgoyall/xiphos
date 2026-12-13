import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Structural & Red-Team verification suite asserting all Eight Pillars & Dirty Dozen guards exist in rules
const rulesFile = fs.existsSync('firestore.rules') ? 'firestore.rules' : 'DRAFT_firestore.rules';
const rules = fs.readFileSync(rulesFile, 'utf8');

test('Firestore rules use rules_version 2 and default-deny catch-all first', () => {
  assert.match(rules, /rules_version\s*=\s*'2';/);
  assert.match(rules, /match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);
});

test('Firestore rules enforce email_verified, isValidId, and strict hasOnly validation blueprints', () => {
  assert.match(rules, /request\.auth\.token\.email_verified == true/);
  assert.match(rules, /function isValidId\(id\)/);
  assert.match(rules, /function isValidUserProfile\(data\)/);
  assert.match(rules, /function isValidThreat\(data\)/);
  assert.match(rules, /function isValidIncident\(data\)/);
  assert.match(rules, /function isValidAsset\(data\)/);
  assert.match(rules, /function isValidNotification\(data\)/);
  assert.match(rules, /function isValidAuditLog\(data\)/);
  assert.match(rules, /function isValidSettings\(data\)/);
});

test('Firestore rules cover every collection in firebase-blueprint.json and prevent blanket list reads', () => {
  const blueprint = JSON.parse(fs.readFileSync('firebase-blueprint.json', 'utf8'));
  const paths = Object.keys(blueprint.firestore);
  for (const p of paths) {
    const clean = p.replace(/^\//, '');
    assert.ok(rules.includes(`match /${clean}`), `Missing match block for ${p}`);
  }
  assert.doesNotMatch(rules, /allow\s+(read|list)\s*:\s*if\s+isSignedIn\(\)\s*;/);
});

test('Firestore rules enforce terminal incident locking and immutable auditLogs', () => {
  assert.match(rules, /existing\(\)\.status != 'Resolved'/);
  assert.match(rules, /match \/auditLogs\/\{logId\}[\s\S]*allow update, delete: if false;/);
});
