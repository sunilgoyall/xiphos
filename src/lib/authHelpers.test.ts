import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BOOTSTRAP_ADMIN_EMAIL,
  buildSafeUserProfilePayload,
  mapFirebaseAuthError,
} from './authHelpers';

test('mapFirebaseAuthError handles common Firebase Auth popup and configuration codes', () => {
  assert.match(
    mapFirebaseAuthError({ code: 'auth/popup-blocked' }),
    /popup was blocked/i
  );
  assert.match(
    mapFirebaseAuthError({ code: 'auth/popup-closed-by-user' }),
    /closed before completing/i
  );
  assert.match(
    mapFirebaseAuthError({ code: 'auth/cancelled-popup-request' }),
    /already open/i
  );
  assert.match(
    mapFirebaseAuthError({ code: 'auth/unauthorized-domain' }, 'app.example.com'),
    /app\.example\.com/
  );
  assert.match(
    mapFirebaseAuthError({ code: 'auth/network-request-failed' }),
    /Network error/i
  );
  assert.match(
    mapFirebaseAuthError({ code: 'auth/operation-not-allowed' }),
    /not enabled/i
  );
  assert.equal(
    mapFirebaseAuthError(new Error('Custom auth error')),
    'Custom auth error'
  );
});

test('buildSafeUserProfilePayload enforces Firestore isValidUserProfile invariants and admin bootstrap rules', () => {
  const bootstrapAdmin = buildSafeUserProfilePayload({
    uid: 'uid-admin-1',
    email: BOOTSTRAP_ADMIN_EMAIL.toUpperCase(),
    displayName: 'Sunil Goyal',
    emailVerified: true,
  });
  assert.equal(bootstrapAdmin.role, 'Administrator');
  assert.equal(bootstrapAdmin.isBootstrapAdmin, true);
  assert.equal(bootstrapAdmin.displayName, 'Sunil Goyal');

  // Unverified email matching bootstrap address must NOT receive Administrator role
  const unverifiedAdmin = buildSafeUserProfilePayload({
    uid: 'uid-admin-2',
    email: BOOTSTRAP_ADMIN_EMAIL,
    displayName: '',
    emailVerified: false,
  });
  assert.equal(unverifiedAdmin.role, 'Viewer');
  assert.equal(unverifiedAdmin.isBootstrapAdmin, false);
  assert.ok(unverifiedAdmin.displayName.length >= 1 && unverifiedAdmin.displayName.length <= 100);

  // Missing displayName & oversized inputs are sanitized to valid bounds
  const sanitized = buildSafeUserProfilePayload({
    uid: 'uid-user-3',
    email: null,
    displayName: 'A'.repeat(200),
    emailVerified: true,
  });
  assert.equal(sanitized.email, 'operator@xiphos.local');
  assert.equal(sanitized.displayName.length, 100);
  assert.equal(sanitized.role, 'Viewer');
});
