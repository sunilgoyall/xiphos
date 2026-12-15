import { initializeApp, getApp, getApps } from 'firebase/app';
import {
  browserLocalPersistence,
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  setPersistence,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import { doc, getDocFromServer, getFirestore } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);

export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

// Persist authenticated sessions cleanly across reloads when storage is available
if (typeof window !== 'undefined') {
  setPersistence(auth, browserLocalPersistence).catch(() => {
    // Fallback to Firebase Auth default persistence in restricted iframe environments
  });
}

// Web OAuth Gmail scopes requested ONLY when explicitly connecting Gmail Security
export const GMAIL_SCOPES = [
  'https://mail.google.com/',
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/gmail.compose',
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/gmail.labels',
  'https://www.googleapis.com/auth/gmail.settings.basic',
] as const;

// Clean Google Sign-In provider (basic identity only — never requests restricted Gmail scopes at login)
export const authGoogleProvider = new GoogleAuthProvider();
authGoogleProvider.setCustomParameters({
  prompt: 'select_account',
});

// Dedicated Gmail OAuth provider used ONLY inside the Gmail Security module
export const gmailGoogleProvider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  gmailGoogleProvider.addScope(scope);
}
gmailGoogleProvider.setCustomParameters({
  include_granted_scopes: 'true',
  prompt: 'consent',
});

// In-memory only OAuth access token cache (never stored in localStorage or sessionStorage)
let isGoogleSigningIn = false;
let cachedGoogleAccessToken: string | null = null;
const tokenListeners = new Set<(token: string | null) => void>();

function setCachedGoogleAccessToken(token: string | null) {
  cachedGoogleAccessToken = token;
  tokenListeners.forEach((listener) => listener(token));
}

export const getGoogleAccessToken = (): string | null => cachedGoogleAccessToken;

export const clearGoogleAccessToken = (): void => {
  setCachedGoogleAccessToken(null);
};

export const subscribeGoogleAccessToken = (
  listener: (token: string | null) => void
): (() => void) => {
  tokenListeners.add(listener);
  listener(cachedGoogleAccessToken);
  return () => {
    tokenListeners.delete(listener);
  };
};

// Clear cached access token automatically whenever Firebase Auth signs out
if (typeof window !== 'undefined') {
  onAuthStateChanged(auth, (fbUser: User | null) => {
    if (!fbUser && !isGoogleSigningIn) {
      setCachedGoogleAccessToken(null);
    }
  });
}

/**
 * Standard Firebase Google Sign-In for XIPHOS operator login.
 * Requests standard OpenID profile/email only so OAuth consent never blocks login.
 */
export const signInWithGoogle = async (): Promise<{
  user: User;
}> => {
  isGoogleSigningIn = true;
  try {
    const result = await signInWithPopup(auth, authGoogleProvider);
    return { user: result.user };
  } finally {
    isGoogleSigningIn = false;
  }
};

/**
 * Explicit Gmail Security OAuth connection.
 * Requests Gmail API scopes only when the operator clicks "Connect Gmail".
 */
export const connectGmailWithGoogle = async (): Promise<{
  user: User;
  accessToken: string;
}> => {
  isGoogleSigningIn = true;
  try {
    const result = await signInWithPopup(auth, gmailGoogleProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error(
        'Google sign-in completed, but no Gmail access token was returned. Please grant Gmail permissions and try again.'
      );
    }
    setCachedGoogleAccessToken(credential.accessToken);
    return { user: result.user, accessToken: credential.accessToken };
  } finally {
    isGoogleSigningIn = false;
  }
};

export const logOut = async () => {
  setCachedGoogleAccessToken(null);
  await signOut(auth);
};

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

if (typeof window !== 'undefined') {
  testConnection();
}
