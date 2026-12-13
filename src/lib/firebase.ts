import { initializeApp, getApp, getApps } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  sendPasswordResetEmail,
  updateProfile,
  signOut,
  type User,
} from 'firebase/auth';
import { doc, getDocFromServer, getFirestore } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);

export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

export const GMAIL_SCOPES = [
  'https://mail.google.com/',
  'https://www.googleapis.com/auth/gmail.addons.current.action.compose',
  'https://www.googleapis.com/auth/gmail.addons.current.message.action',
  'https://www.googleapis.com/auth/gmail.addons.current.message.metadata',
  'https://www.googleapis.com/auth/gmail.addons.current.message.readonly',
  'https://www.googleapis.com/auth/gmail.compose',
  'https://www.googleapis.com/auth/gmail.insert',
  'https://www.googleapis.com/auth/gmail.labels',
  'https://www.googleapis.com/auth/gmail.metadata',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/gmail.settings.basic',
  'https://www.googleapis.com/auth/gmail.settings.sharing',
] as const;

export const googleProvider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  googleProvider.addScope(scope);
}
googleProvider.setCustomParameters({
  include_granted_scopes: 'true',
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

export const signInWithGoogle = async (): Promise<{
  user: User;
  accessToken: string | null;
}> => {
  isGoogleSigningIn = true;
  try {
    const result = await signInWithPopup(auth, googleProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    const accessToken = credential?.accessToken ?? null;
    setCachedGoogleAccessToken(accessToken);
    return { user: result.user, accessToken };
  } finally {
    isGoogleSigningIn = false;
  }
};

export const connectGmailWithGoogle = async (): Promise<{
  user: User;
  accessToken: string;
}> => {
  isGoogleSigningIn = true;
  try {
    const result = await signInWithPopup(auth, googleProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google sign-in completed, but no Gmail access token was returned. Please grant Gmail permissions and try again.');
    }
    setCachedGoogleAccessToken(credential.accessToken);
    return { user: result.user, accessToken: credential.accessToken };
  } finally {
    isGoogleSigningIn = false;
  }
};

export const signInWithEmail = (email: string, password: string) =>
  signInWithEmailAndPassword(auth, email, password);

export const registerWithEmail = async (email: string, password: string, displayName: string) => {
  const cred = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName.trim()) {
    await updateProfile(cred.user, { displayName: displayName.trim() });
  }
  return cred;
};

export const recoverPassword = (email: string) => sendPasswordResetEmail(auth, email);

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
