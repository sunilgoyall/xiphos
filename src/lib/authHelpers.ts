import type { UserRole } from '../types/xiphos';

export const BOOTSTRAP_ADMIN_EMAIL = 'sunilgoyal8769@gmail.com';

export interface FirebaseAuthErrorLike {
  code?: string;
  message?: string;
}

/**
 * Translates Firebase Auth error codes into clear, actionable operator messages.
 */
export function mapFirebaseAuthError(err: unknown, hostname = ''): string {
  const code = (err as FirebaseAuthErrorLike)?.code ?? '';

  switch (code) {
    case 'auth/popup-blocked':
      return 'Sign-in popup was blocked by your browser. Allow popups for this site and retry, or launch an Instant Clean Workspace below.';
    case 'auth/popup-closed-by-user':
      return 'Google sign-in popup was closed before completing authentication. Click Sign in with Google to try again.';
    case 'auth/cancelled-popup-request':
      return 'Another sign-in popup is already open. Complete that sign-in window or retry in a moment.';
    case 'auth/unauthorized-domain':
      return hostname
        ? `This domain (${hostname}) is not authorized in Firebase Authentication. Add it under Firebase Console → Authentication → Settings → Authorized domains, or use Instant Clean Workspace.`
        : 'This domain is not authorized in Firebase Authentication. Add it in Firebase Console Authorized domains, or use Instant Clean Workspace.';
    case 'auth/network-request-failed':
      return 'Network error while reaching Google Authentication. Verify your connection and try again.';
    case 'auth/operation-not-allowed':
      return 'This sign-in provider is not enabled in Firebase Authentication. Use Sign in with Google or launch an Instant Clean Workspace.';
    case 'auth/user-disabled':
      return 'This operator account has been disabled by an administrator.';
    case 'auth/account-exists-with-different-credential':
      return 'An account already exists with this email using a different sign-in provider.';
    case 'auth/internal-error':
      return 'Authentication service encountered a temporary error. Please retry Sign in with Google or open an Instant Clean Workspace.';
    default: {
      if (err instanceof Error && err.message) {
        return err.message;
      }
      return 'Google authentication failed. Please try again.';
    }
  }
}

export interface SafeUserProfileInput {
  uid: string;
  email: string | null | undefined;
  displayName: string | null | undefined;
  emailVerified: boolean;
}

export interface SafeUserProfileData {
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
  department: string;
  isBootstrapAdmin: boolean;
}

/**
 * Produces a schema-compliant user profile payload matching firestore.rules isValidUserProfile().
 */
export function buildSafeUserProfilePayload(input: SafeUserProfileInput): SafeUserProfileData {
  const rawEmail = (input.email ?? '').trim();
  const safeEmail =
    rawEmail.length >= 3 && rawEmail.includes('@')
      ? rawEmail.slice(0, 254)
      : 'operator@xiphos.local';

  const isBootstrapAdmin =
    safeEmail.toLowerCase() === BOOTSTRAP_ADMIN_EMAIL && Boolean(input.emailVerified);

  const fallbackName = safeEmail.split('@')[0]?.trim() || 'SOC Operator';
  const safeDisplayName = ((input.displayName ?? '').trim() || fallbackName).slice(0, 100);

  return {
    uid: input.uid.trim(),
    email: safeEmail,
    displayName: safeDisplayName,
    role: isBootstrapAdmin ? 'Administrator' : 'Viewer',
    department: 'Security Operations',
    isBootstrapAdmin,
  };
}
