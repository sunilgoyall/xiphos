import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { onAuthStateChanged } from 'firebase/auth';
import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import { auth, db, logOut } from '../lib/firebase';
import { buildSafeUserProfilePayload } from '../lib/authHelpers';
import { handleFirestoreError, OperationType } from '../lib/firestoreErrors';
import { calculateSecurityHealthScore } from '../engine/mlEngine';
import {
  maskWebhookSecret,
  shouldDispatchAlertToWebhook,
  validateWebhookTarget,
} from '../engine/webhookEngine';
import {
  buildPlaybookExecutionSummary,
  evaluateAllPlaybooks,
  normalizeHostIdentifier,
  validatePlaybookRuleInput,
} from '../engine/playbookEngine';
import type {
  AlertNotification,
  AuditLogEntry,
  AuthorizedAsset,
  HealthScoreBreakdown,
  IncidentPriority,
  IncidentStatus,
  IntegrationStatus,
  MalwareReport,
  NavSection,
  NetworkFlow,
  PhishingReport,
  PlatformSettings,
  PlaybookExecutionRecord,
  PlaybookRule,
  PlaybookRuleInput,
  SecurityIncident,
  Severity,
  ThreatCategory,
  ThreatEvent,
  UserProfile,
  UserRole,
  VulnerabilityRecord,
  WebhookChannelConfig,
  WebhookDeliveryLog,
  WebhookProvider,
} from '../types/xiphos';

const WEBHOOKS_STORAGE_KEY = 'xiphos_webhooks_v1';
const WEBHOOK_LOGS_STORAGE_KEY = 'xiphos_webhook_logs_v1';
const PLAYBOOKS_STORAGE_KEY = 'xiphos_playbooks_v1';
const PLAYBOOK_LOGS_STORAGE_KEY = 'xiphos_playbook_logs_v1';
const ASSET_QUARANTINE_STORAGE_KEY = 'xiphos_asset_quarantine_v1';

interface PersistedQuarantineState {
  quarantineStatus: 'Quarantined';
  quarantinedAt: string;
  quarantineReason: string;
  quarantinedByRuleId?: string;
  quarantinedByRuleName?: string;
  quarantinedByThreatId?: string;
}

interface XiphosContextValue {
  user: UserProfile | null;
  authReady: boolean;
  wsConnected: boolean;
  activeNav: NavSection;
  setActiveNav: (nav: NavSection) => void;
  globalSearch: string;
  setGlobalSearch: (q: string) => void;

  // Core data stores
  threats: ThreatEvent[];
  incidents: SecurityIncident[];
  assets: AuthorizedAsset[];
  vulnerabilities: VulnerabilityRecord[];
  networkFlows: NetworkFlow[];
  malwareReports: MalwareReport[];
  phishingReports: PhishingReport[];
  notifications: AlertNotification[];
  auditLogs: AuditLogEntry[];
  settings: PlatformSettings;
  integrations: IntegrationStatus[];
  healthScore: HealthScoreBreakdown;
  managedUsers: UserProfile[];
  webhooks: WebhookChannelConfig[];
  webhookDeliveries: WebhookDeliveryLog[];
  playbookRules: PlaybookRule[];
  playbookExecutions: PlaybookExecutionRecord[];

  // Actions
  enterDemoSession: (role: UserRole) => void;
  signOutSession: () => Promise<void>;
  addThreat: (t: Omit<ThreatEvent, 'id' | 'ownerId' | 'timestamp'>) => Promise<ThreatEvent>;
  updateThreat: (id: string, patch: Partial<ThreatEvent>) => Promise<void>;
  promoteThreatToIncident: (threat: ThreatEvent) => Promise<SecurityIncident>;
  createIncident: (input: {
    title: string;
    description: string;
    severity: Severity;
    priority: IncidentPriority;
    assignee: string;
    sourceThreatId?: string;
    dataState?: 'LIVE' | 'ANALYZED' | 'DEMO';
    recommendedActions?: string[];
  }) => Promise<SecurityIncident>;
  updateIncidentStatus: (id: string, status: IncidentStatus) => Promise<void>;
  updateIncidentDetails: (id: string, patch: Partial<SecurityIncident>) => Promise<void>;
  addIncidentNote: (id: string, content: string) => Promise<void>;
  executeContainmentAction: (id: string, actionLabel: string) => Promise<void>;
  addAsset: (asset: Omit<AuthorizedAsset, 'id' | 'ownerId' | 'lastScannedAt'>) => Promise<AuthorizedAsset>;
  removeAsset: (id: string) => Promise<void>;
  quarantineAsset: (
    assetId: string,
    reason: string,
    meta?: { ruleId?: string; ruleName?: string; threatId?: string }
  ) => Promise<void>;
  releaseAssetQuarantine: (assetId: string) => Promise<void>;
  setVulnerabilities: React.Dispatch<React.SetStateAction<VulnerabilityRecord[]>>;
  mergeNetworkFlows: (flows: NetworkFlow[]) => void;
  addMalwareReport: (report: MalwareReport) => void;
  addPhishingReport: (report: PhishingReport) => void;
  markNotificationRead: (id: string) => Promise<void>;
  markAllNotificationsRead: () => Promise<void>;
  saveSettings: (next: Partial<PlatformSettings>) => Promise<void>;
  updateManagedUserRole: (uid: string, role: UserRole) => Promise<void>;
  recordAudit: (action: string, target: string, outcome: AuditLogEntry['outcome'], details: string) => Promise<void>;
  triggerSimulatedThreatEvent: () => Promise<void>;
  addWebhook: (input: {
    provider: WebhookProvider;
    label: string;
    endpointUrl: string;
    minSeverity: 'Critical' | 'High';
    includeDemoEvents: boolean;
  }) => Promise<WebhookChannelConfig>;
  toggleWebhook: (id: string) => Promise<void>;
  removeWebhook: (id: string) => Promise<void>;
  testWebhook: (id: string) => Promise<WebhookDeliveryLog>;
  addPlaybookRule: (input: PlaybookRuleInput) => Promise<PlaybookRule>;
  togglePlaybookRule: (id: string) => Promise<void>;
  removePlaybookRule: (id: string) => Promise<void>;
  simulateCriticalAiThreatForHost: (targetHost?: string) => Promise<ThreatEvent>;
}

const DEFAULT_SETTINGS: PlatformSettings = {
  ownerId: '',
  organizationName: 'XIPHOS Security Operations',
  anomalyThreshold: 0.56,
  retentionDays: 90,
  emailAlertsEnabled: false,
  alertEmail: '',
  updatedAt: new Date(0).toISOString(),
};

const XiphosContext = createContext<XiphosContextValue | null>(null);

export const XiphosProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [globalSearch, setGlobalSearch] = useState('');

  const [threats, setThreats] = useState<ThreatEvent[]>([]);
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [assets, setAssets] = useState<AuthorizedAsset[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityRecord[]>([]);
  const [networkFlows, setNetworkFlows] = useState<NetworkFlow[]>([]);
  const [malwareReports, setMalwareReports] = useState<MalwareReport[]>([]);
  const [phishingReports, setPhishingReports] = useState<PhishingReport[]>([]);
  const [notifications, setNotifications] = useState<AlertNotification[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [settings, setSettings] = useState<PlatformSettings>(DEFAULT_SETTINGS);
  const [integrations, setIntegrations] = useState<IntegrationStatus[]>([]);
  const [managedUsers, setManagedUsers] = useState<UserProfile[]>([]);

  const wsRef = useRef<WebSocket | null>(null);
  const isDemoSessionRef = useRef(false);
  const threatsRef = useRef<ThreatEvent[]>(threats);
  const incidentsRef = useRef<SecurityIncident[]>(incidents);
  const assetsRef = useRef<AuthorizedAsset[]>(assets);
  const notificationsRef = useRef<AlertNotification[]>(notifications);

  useEffect(() => {
    threatsRef.current = threats;
  }, [threats]);

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);

  useEffect(() => {
    assetsRef.current = assets;
  }, [assets]);

  useEffect(() => {
    notificationsRef.current = notifications;
  }, [notifications]);

  const [quarantineMap, setQuarantineMap] = useState<Record<string, PersistedQuarantineState>>(() => {
    try {
      const raw = localStorage.getItem(ASSET_QUARANTINE_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, PersistedQuarantineState>;
        if (parsed && typeof parsed === 'object') return parsed;
      }
    } catch {
      // ignore storage errors
    }
    return {};
  });

  const quarantineMapRef = useRef<Record<string, PersistedQuarantineState>>(quarantineMap);
  useEffect(() => {
    quarantineMapRef.current = quarantineMap;
    try {
      localStorage.setItem(ASSET_QUARANTINE_STORAGE_KEY, JSON.stringify(quarantineMap));
    } catch {
      // ignore
    }
  }, [quarantineMap]);

  const [playbookRules, setPlaybookRules] = useState<PlaybookRule[]>(() => {
    try {
      const raw = localStorage.getItem(PLAYBOOKS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as PlaybookRule[];
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // ignore storage errors
    }
    return [];
  });

  const [playbookExecutions, setPlaybookExecutions] = useState<PlaybookExecutionRecord[]>(() => {
    try {
      const raw = localStorage.getItem(PLAYBOOK_LOGS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as PlaybookExecutionRecord[];
        if (Array.isArray(parsed)) return parsed.slice(0, 60);
      }
    } catch {
      // ignore storage errors
    }
    return [];
  });

  const playbooksRef = useRef<PlaybookRule[]>(playbookRules);
  useEffect(() => {
    playbooksRef.current = playbookRules;
    try {
      localStorage.setItem(PLAYBOOKS_STORAGE_KEY, JSON.stringify(playbookRules));
    } catch {
      // ignore
    }
  }, [playbookRules]);

  useEffect(() => {
    try {
      localStorage.setItem(PLAYBOOK_LOGS_STORAGE_KEY, JSON.stringify(playbookExecutions.slice(0, 60)));
    } catch {
      // ignore
    }
  }, [playbookExecutions]);

  const [webhooks, setWebhooks] = useState<WebhookChannelConfig[]>(() => {
    try {
      const raw = localStorage.getItem(WEBHOOKS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Array<WebhookChannelConfig & { provider: string }>;
        if (Array.isArray(parsed)) {
          return parsed.filter((w) => w && w.provider === 'slack') as WebhookChannelConfig[];
        }
      }
    } catch {
      // ignore storage errors
    }
    return [];
  });

  const [webhookDeliveries, setWebhookDeliveries] = useState<WebhookDeliveryLog[]>(() => {
    try {
      const raw = localStorage.getItem(WEBHOOK_LOGS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Array<WebhookDeliveryLog & { provider: string }>;
        if (Array.isArray(parsed)) {
          return parsed
            .filter((d) => d && d.provider === 'slack')
            .slice(0, 30) as WebhookDeliveryLog[];
        }
      }
    } catch {
      // ignore storage errors
    }
    return [];
  });

  const webhooksRef = useRef<WebhookChannelConfig[]>(webhooks);
  useEffect(() => {
    webhooksRef.current = webhooks;
    try {
      localStorage.setItem(WEBHOOKS_STORAGE_KEY, JSON.stringify(webhooks));
    } catch {
      // ignore
    }
  }, [webhooks]);

  useEffect(() => {
    try {
      localStorage.setItem(WEBHOOK_LOGS_STORAGE_KEY, JSON.stringify(webhookDeliveries.slice(0, 30)));
    } catch {
      // ignore
    }
  }, [webhookDeliveries]);

  // Fetch backend integration status once on boot
  useEffect(() => {
    fetch('/api/integrations/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.integrations) setIntegrations(data.integrations);
      })
      .catch(() => {});
  }, []);

  // Support ?autostart=1 for immediate workspace access (Ultra Mode & quick previews)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('autostart') === '1') {
      const demoUser: UserProfile = {
        uid: 'demo-operator',
        email: 'soc-admin@xiphos.local',
        displayName: 'SOC Administrator',
        role: 'Administrator',
        department: 'Threat Defense',
        isDemo: true,
      };
      isDemoSessionRef.current = true;
      setUser(demoUser);
      setManagedUsers([demoUser]);
      setAuthReady(true);
    }
  }, []);

  // Load Firestore records for authenticated real Firebase user
  const hydrateFromFirestore = useCallback(async (uid: string, email: string, role: UserRole) => {
    try {
      const [threatSnap, incSnap, assetSnap, notifSnap, auditSnap] = await Promise.all([
        getDocs(query(collection(db, 'threats'), where('ownerId', '==', uid), limit(50))),
        getDocs(query(collection(db, 'incidents'), where('ownerId', '==', uid), limit(50))),
        getDocs(query(collection(db, 'assets'), where('ownerId', '==', uid), limit(50))),
        getDocs(query(collection(db, 'notifications'), where('ownerId', '==', uid), limit(50))),
        getDocs(query(collection(db, 'auditLogs'), where('ownerId', '==', uid), limit(50))),
      ]);

      if (!threatSnap.empty) {
        setThreats(
          threatSnap.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              ownerId: data.ownerId,
              title: data.title,
              category: data.category,
              severity: data.severity,
              dataState: data.dataState,
              sourceIp: data.sourceIp,
              targetAsset: data.targetAsset,
              region: data.region || 'North America',
              countryCode: data.countryCode || 'US',
              confidence: data.confidence ?? 85,
              status: data.status,
              mlModel: data.mlModel || 'XIPHOS Engine',
              evidenceSummary: data.evidenceSummary || '',
              timestamp: data.createdAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
            } as ThreatEvent;
          })
        );
      } else {
        setThreats([]);
      }

      if (!incSnap.empty) {
        setIncidents(
          incSnap.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              ownerId: data.ownerId,
              title: data.title,
              description: data.description,
              severity: data.severity,
              priority: data.priority,
              status: data.status,
              assignee: data.assignee,
              sourceThreatId: data.sourceThreatId,
              dataState: data.dataState || 'ANALYZED',
              notes: Array.isArray(data.notes) ? data.notes : [],
              recommendedActions: Array.isArray(data.recommendedActions) ? data.recommendedActions : [],
              createdAt: data.createdAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
              updatedAt: data.updatedAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
            } as SecurityIncident;
          })
        );
      } else {
        setIncidents([]);
      }

      if (!assetSnap.empty) {
        const qMap = quarantineMapRef.current;
        setAssets(
          assetSnap.docs.map((d) => {
            const data = d.data();
            const qState =
              qMap[d.id] ??
              qMap[normalizeHostIdentifier(data.name)] ??
              qMap[normalizeHostIdentifier(data.ipOrHost)];
            return {
              id: d.id,
              ownerId: data.ownerId,
              name: data.name,
              assetType: data.assetType,
              ipOrHost: data.ipOrHost,
              osOrStack: data.osOrStack || 'Unspecified',
              criticality: data.criticality,
              authorized: Boolean(data.authorized),
              openVulnerabilities: data.openVulnerabilities ?? 0,
              lastScannedAt: data.updatedAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
              quarantineStatus: qState ? 'Quarantined' : 'Online',
              quarantinedAt: qState?.quarantinedAt,
              quarantineReason: qState?.quarantineReason,
              quarantinedByRuleId: qState?.quarantinedByRuleId,
              quarantinedByRuleName: qState?.quarantinedByRuleName,
              quarantinedByThreatId: qState?.quarantinedByThreatId,
            } as AuthorizedAsset;
          })
        );
      } else {
        setAssets([]);
      }

      if (!notifSnap.empty) {
        setNotifications(
          notifSnap.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              ownerId: data.ownerId,
              title: data.title,
              message: data.message,
              severity: data.severity,
              category: data.category,
              read: Boolean(data.read),
              createdAt: data.createdAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
            } as AlertNotification;
          })
        );
      } else {
        setNotifications([]);
      }

      if (!auditSnap.empty) {
        setAuditLogs(
          auditSnap.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              ownerId: data.ownerId,
              actorEmail: data.actorEmail,
              action: data.action,
              target: data.target,
              outcome: data.outcome,
              details: data.details || '',
              createdAt: data.createdAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
            } as AuditLogEntry;
          })
        );
      } else {
        setAuditLogs([]);
      }

      const settingsRef = doc(db, 'settings', uid);
      const settingsDoc = await getDoc(settingsRef);
      if (settingsDoc.exists()) {
        const s = settingsDoc.data();
        setSettings({
          ownerId: uid,
          organizationName: s.organizationName || 'XIPHOS Security Operations',
          anomalyThreshold: Number(s.anomalyThreshold ?? 0.56),
          retentionDays: Number(s.retentionDays ?? 90),
          emailAlertsEnabled: Boolean(s.emailAlertsEnabled),
          alertEmail: s.alertEmail || email,
          updatedAt: s.updatedAt?.toDate?.()?.toISOString?.() ?? new Date().toISOString(),
        });
      }

      if (role === 'Administrator') {
        try {
          const usersSnap = await getDocs(query(collection(db, 'users'), limit(50)));
          if (!usersSnap.empty) {
            setManagedUsers(
              usersSnap.docs.map((d) => {
                const u = d.data();
                return {
                  uid: u.uid || d.id,
                  email: u.email || '',
                  displayName: u.displayName || u.email || d.id,
                  role: (u.role as UserRole) || 'Viewer',
                  department: u.department || 'Security Operations',
                  isDemo: false,
                };
              })
            );
          }
        } catch {
          // non-admin or rules-restricted fallback keeps current user profile
        }
      }
    } catch (err) {
      console.warn('Firestore workspace hydration notice:', err);
    }
  }, []);

  // Subscribe to Firebase Auth state
  useEffect(() => {
    let active = true;
    const unsub = onAuthStateChanged(auth, async (fbUser) => {
      if (!active) return;

      if (!fbUser) {
        // Clear any real Firebase session cleanly if user signed out; preserve explicit local demo session
        if (!isDemoSessionRef.current) {
          setUser(null);
          setManagedUsers([]);
          setThreats([]);
          setIncidents([]);
          setAssets([]);
          setVulnerabilities([]);
          setNetworkFlows([]);
          setMalwareReports([]);
          setPhishingReports([]);
          setNotifications([]);
          setAuditLogs([]);
          setSettings(DEFAULT_SETTINGS);
        }
        setAuthReady(true);
        return;
      }

      isDemoSessionRef.current = false;
      const safe = buildSafeUserProfilePayload({
        uid: fbUser.uid,
        email: fbUser.email,
        displayName: fbUser.displayName,
        emailVerified: fbUser.emailVerified,
      });

      const initialProfile: UserProfile = {
        uid: safe.uid,
        email: safe.email,
        displayName: safe.displayName,
        role: safe.role,
        department: safe.department,
        isDemo: false,
      };

      // Transition operator into the workspace immediately so slow/offline Firestore never freezes login
      setUser(initialProfile);
      setManagedUsers([initialProfile]);
      setAuthReady(true);

      let resolvedRole: UserRole = safe.role;
      let resolvedName = safe.displayName;
      let resolvedDept = safe.department;

      try {
        const userRef = doc(db, 'users', safe.uid);
        const snap = await getDoc(userRef);
        if (!active) return;
        if (snap.exists()) {
          const data = snap.data();
          resolvedRole = (data.role as UserRole) || safe.role;
          resolvedName = (typeof data.displayName === 'string' && data.displayName.trim()) || safe.displayName;
          resolvedDept = (typeof data.department === 'string' && data.department.trim()) || safe.department;
        } else if (fbUser.emailVerified) {
          await setDoc(userRef, {
            uid: safe.uid,
            email: safe.email,
            displayName: safe.displayName,
            role: safe.role,
            department: safe.department,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }
      } catch (err) {
        console.warn('Profile sync note:', err);
      }

      if (!active) return;
      const syncedProfile: UserProfile = {
        uid: safe.uid,
        email: safe.email,
        displayName: resolvedName,
        role: resolvedRole,
        department: resolvedDept,
        isDemo: false,
      };
      setUser(syncedProfile);
      setManagedUsers((prev) => (prev.length <= 1 ? [syncedProfile] : prev));

      await hydrateFromFirestore(safe.uid, safe.email, resolvedRole);
    });
    return () => {
      active = false;
      unsub();
    };
  }, [hydrateFromFirestore]);

  // Real-time WebSocket connection to /ws
  useEffect(() => {
    if (!user) return;
    let active = true;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (!active) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
      wsRef.current = ws;

      ws.onopen = () => {
        if (active) setWsConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data) as { type: string; payload: Record<string, unknown> };
          if (msg.type === 'threat:created' && msg.payload?.id) {
            const incoming = msg.payload as unknown as ThreatEvent;
            setThreats((prev) => (prev.some((t) => t.id === incoming.id) ? prev : [incoming, ...prev]));
          } else if (msg.type === 'incident:updated' && msg.payload?.id) {
            const incoming = msg.payload as unknown as SecurityIncident;
            setIncidents((prev) => {
              const exists = prev.some((i) => i.id === incoming.id);
              return exists
                ? prev.map((i) => (i.id === incoming.id ? { ...i, ...incoming } : i))
                : [incoming, ...prev];
            });
          } else if (msg.type === 'notification:created' && msg.payload?.id) {
            const incoming = msg.payload as unknown as AlertNotification;
            setNotifications((prev) => (prev.some((n) => n.id === incoming.id) ? prev : [incoming, ...prev]));
          }
        } catch {
          // ignore non-JSON WS frames
        }
      };

      ws.onclose = () => {
        if (active) {
          setWsConnected(false);
          reconnectTimer = setTimeout(connect, 4000);
        }
      };
    };

    connect();
    return () => {
      active = false;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [user]);

  const emitWs = useCallback((type: string, payload: unknown) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type, payload }));
    }
  }, []);

  const recordAudit = useCallback(
    async (action: string, target: string, outcome: AuditLogEntry['outcome'], details: string) => {
      if (!user) return;
      const entry: AuditLogEntry = {
        id: `AUD-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        ownerId: user.uid,
        actorEmail: user.email,
        action: action.slice(0, 100),
        target: target.slice(0, 160),
        outcome,
        details: details.slice(0, 500),
        createdAt: new Date().toISOString(),
      };
      setAuditLogs((prev) => [entry, ...prev].slice(0, 200));

      if (!user.isDemo && auth.currentUser) {
        try {
          await addDoc(collection(db, 'auditLogs'), {
            ownerId: user.uid,
            actorEmail: user.email.slice(0, 254),
            action: entry.action,
            target: entry.target,
            outcome: entry.outcome,
            details: entry.details,
            createdAt: serverTimestamp(),
          });
        } catch (err) {
          handleFirestoreError(err, OperationType.CREATE, 'auditLogs');
        }
      }
    },
    [user]
  );

  const enterDemoSession = useCallback((role: UserRole) => {
    const email = role === 'Administrator' ? 'soc-admin@xiphos.local' : role === 'Security Analyst' ? 'analyst@xiphos.local' : 'viewer@xiphos.local';
    const demoUser: UserProfile = {
      uid: 'demo-operator',
      email,
      displayName: `${role} Session`,
      role,
      department: 'Security Operations',
      isDemo: true,
    };
    isDemoSessionRef.current = true;
    setUser(demoUser);
    setManagedUsers([demoUser]);
    setThreats([]);
    setIncidents([]);
    setAssets([]);
    setVulnerabilities([]);
    setNetworkFlows([]);
    setMalwareReports([]);
    setPhishingReports([]);
    setNotifications([]);
    setAuditLogs([]);
    setSettings({
      ownerId: demoUser.uid,
      organizationName: 'XIPHOS Security Operations',
      anomalyThreshold: 0.56,
      retentionDays: 90,
      emailAlertsEnabled: false,
      alertEmail: email,
      updatedAt: new Date().toISOString(),
    });
  }, []);

  const signOutSession = useCallback(async () => {
    isDemoSessionRef.current = false;
    if (auth.currentUser || (user && !user.isDemo)) {
      await logOut().catch(() => {});
    }
    setUser(null);
    setManagedUsers([]);
    setThreats([]);
    setIncidents([]);
    setAssets([]);
    setVulnerabilities([]);
    setNetworkFlows([]);
    setMalwareReports([]);
    setPhishingReports([]);
    setNotifications([]);
    setAuditLogs([]);
    setSettings(DEFAULT_SETTINGS);
    setActiveNav('overview');
  }, [user]);

  const executePlaybooksForThreat = useCallback(
    async (threat: ThreatEvent): Promise<PlaybookExecutionRecord[]> => {
      const activeRules = playbooksRef.current;
      if (activeRules.length === 0) return [];

      const uid = user?.uid ?? 'demo-operator';
      let workingAssets = [...assetsRef.current];
      const matches = evaluateAllPlaybooks(activeRules, threat, workingAssets);
      if (matches.length === 0) return [];

      const newRecords: PlaybookExecutionRecord[] = [];
      const triggeredRuleIds = new Set<string>();
      let threatWasBlocked = false;
      let primaryQuarantinedAssetName: string | undefined;
      let primaryRuleName: string | undefined;

      for (const match of matches) {
        const nowIso = new Date().toISOString();
        const actionsTaken: string[] = [];
        let quarantinedAssetId: string | undefined;
        let quarantinedAssetName: string | undefined;
        let incidentId: string | undefined;
        let outcome: PlaybookExecutionRecord['outcome'] = 'Executed';

        if (match.rule.actions.quarantineHost) {
          if (match.assetsToQuarantine.length > 0) {
            for (const targetAsset of match.assetsToQuarantine) {
              const reason = `Auto-quarantined by SOC playbook "${match.rule.name}" upon ${threat.severity} AI classification (${threat.mlModel}, ${threat.confidence}% confidence): ${threat.title}`;
              const qState: PersistedQuarantineState = {
                quarantineStatus: 'Quarantined',
                quarantinedAt: nowIso,
                quarantineReason: reason,
                quarantinedByRuleId: match.rule.id,
                quarantinedByRuleName: match.rule.name,
                quarantinedByThreatId: threat.id,
              };
              const updatedAsset: AuthorizedAsset = {
                ...targetAsset,
                ...qState,
              };
              workingAssets = workingAssets.map((a) => (a.id === targetAsset.id ? updatedAsset : a));
              setAssets((prev) => prev.map((a) => (a.id === targetAsset.id ? updatedAsset : a)));
              setQuarantineMap((prev) => ({
                ...prev,
                [targetAsset.id]: qState,
                [normalizeHostIdentifier(targetAsset.name)]: qState,
                [normalizeHostIdentifier(targetAsset.ipOrHost)]: qState,
              }));
              quarantinedAssetId = targetAsset.id;
              quarantinedAssetName = targetAsset.name;
              if (!primaryQuarantinedAssetName) primaryQuarantinedAssetName = targetAsset.name;
              actionsTaken.push(`Quarantined Host (${targetAsset.name})`);
              await recordAudit(
                'PLAYBOOK_AUTO_QUARANTINE',
                targetAsset.name,
                'Success',
                `Playbook "${match.rule.name}" isolated host ${targetAsset.name} (${targetAsset.ipOrHost}) after ${threat.severity} AI classification (${threat.confidence}% confidence).`
              );
            }
          } else if (match.shouldAutoRegisterTargetHost && match.normalizedTargetHost) {
            const hostName = threat.targetAsset.trim().slice(0, 120) || match.normalizedTargetHost;
            let newAssetId = `AST-${Date.now().toString().slice(-4)}-${Math.floor(Math.random() * 90 + 10)}`;
            if (user && !user.isDemo && auth.currentUser) {
              try {
                const ref = await addDoc(collection(db, 'assets'), {
                  ownerId: uid,
                  name: hostName,
                  assetType: 'Server',
                  ipOrHost: hostName.slice(0, 255),
                  osOrStack: 'Auto-Discovered Compromised Host',
                  criticality: 'Critical',
                  authorized: false,
                  openVulnerabilities: 0,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
                newAssetId = ref.id;
              } catch (err) {
                handleFirestoreError(err, OperationType.CREATE, 'assets');
              }
            }
            const reason = `Auto-enrolled & quarantined by SOC playbook "${match.rule.name}" upon ${threat.severity} AI classification (${threat.mlModel}, ${threat.confidence}% confidence): ${threat.title}`;
            const qState: PersistedQuarantineState = {
              quarantineStatus: 'Quarantined',
              quarantinedAt: nowIso,
              quarantineReason: reason,
              quarantinedByRuleId: match.rule.id,
              quarantinedByRuleName: match.rule.name,
              quarantinedByThreatId: threat.id,
            };
            const enrolledAsset: AuthorizedAsset = {
              id: newAssetId,
              ownerId: uid,
              name: hostName,
              assetType: 'Server',
              ipOrHost: hostName,
              osOrStack: 'Auto-Discovered Compromised Host',
              criticality: 'Critical',
              authorized: false,
              openVulnerabilities: 0,
              lastScannedAt: nowIso,
              ...qState,
            };
            workingAssets = [enrolledAsset, ...workingAssets];
            setAssets((prev) => [enrolledAsset, ...prev]);
            setQuarantineMap((prev) => ({
              ...prev,
              [enrolledAsset.id]: qState,
              [normalizeHostIdentifier(enrolledAsset.name)]: qState,
            }));
            quarantinedAssetId = enrolledAsset.id;
            quarantinedAssetName = enrolledAsset.name;
            if (!primaryQuarantinedAssetName) primaryQuarantinedAssetName = enrolledAsset.name;
            actionsTaken.push(`Auto-Enrolled & Quarantined Host (${enrolledAsset.name})`);
            await recordAudit(
              'PLAYBOOK_AUTO_QUARANTINE',
              enrolledAsset.name,
              'Success',
              `Playbook "${match.rule.name}" auto-enrolled and isolated compromised host ${enrolledAsset.name} (${threat.severity}, ${threat.confidence}% confidence).`
            );
          } else if (match.alreadyQuarantinedAssets.length > 0) {
            const firstAlready = match.alreadyQuarantinedAssets[0];
            quarantinedAssetId = firstAlready.id;
            quarantinedAssetName = firstAlready.name;
            if (!primaryQuarantinedAssetName) primaryQuarantinedAssetName = firstAlready.name;
            outcome = 'Already Quarantined';
            actionsTaken.push(`Host Already Quarantined (${firstAlready.name})`);
          }
        }

        if (match.rule.actions.blockThreat && !threatWasBlocked) {
          threatWasBlocked = true;
          actionsTaken.push('Threat Blocked');
        }

        if (match.rule.actions.createP1Incident) {
          const existingLinked = incidentsRef.current.find((i) => i.sourceThreatId === threat.id);
          if (!existingLinked) {
            let incId = `INC-${new Date().getFullYear()}-${String(incidentsRef.current.length + 42).padStart(3, '0')}`;
            const incTitle = `[Auto-Playbook] Quarantined ${quarantinedAssetName ?? threat.targetAsset}: ${threat.title}`.slice(0, 180);
            const incDesc = `Automated SOC playbook "${match.rule.name}" triggered on ${threat.severity} AI classification (${threat.mlModel}, ${threat.confidence}% confidence). Target host: ${quarantinedAssetName ?? threat.targetAsset}. Source IP: ${threat.sourceIp}. Evidence: ${threat.evidenceSummary}`.slice(0, 2000);
            const recActions = [
              `Verify network isolation of quarantined host ${quarantinedAssetName ?? threat.targetAsset}.`,
              `Collect volatile memory and process forensic snapshot before releasing quarantine.`,
              `Block external indicator ${threat.sourceIp} across perimeter firewalls.`,
            ];
            if (user && !user.isDemo && auth.currentUser) {
              try {
                const ref = await addDoc(collection(db, 'incidents'), {
                  ownerId: uid,
                  title: incTitle,
                  description: incDesc,
                  severity: threat.severity,
                  priority: 'P1',
                  status: 'Mitigating',
                  assignee: (user?.email ?? 'soc-automation@xiphos.local').slice(0, 120),
                  sourceThreatId: threat.id.slice(0, 128),
                  dataState: threat.dataState,
                  notes: [],
                  recommendedActions: recActions,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
                incId = ref.id;
              } catch (err) {
                handleFirestoreError(err, OperationType.CREATE, 'incidents');
              }
            }
            const autoInc: SecurityIncident = {
              id: incId,
              ownerId: uid,
              title: incTitle,
              description: incDesc,
              severity: threat.severity,
              priority: 'P1',
              status: 'Mitigating',
              assignee: user?.email ?? 'soc-automation@xiphos.local',
              sourceThreatId: threat.id,
              dataState: threat.dataState,
              notes: [
                {
                  id: `note-pb-${Date.now()}`,
                  author: 'xiphos-soar-engine@xiphos.local',
                  content: `Automated containment executed via playbook "${match.rule.name}": ${actionsTaken.join(', ')}.`,
                  timestamp: nowIso,
                },
              ],
              recommendedActions: recActions,
              containmentStatus: `Auto-Quarantined by Playbook: ${match.rule.name}`,
              createdAt: nowIso,
              updatedAt: nowIso,
            };
            incidentsRef.current = [autoInc, ...incidentsRef.current];
            setIncidents((prev) => [autoInc, ...prev]);
            emitWs('incident:updated', autoInc);
            incidentId = autoInc.id;
            actionsTaken.push(`Opened P1 Incident (${autoInc.id})`);
          }
        }

        if (match.rule.actions.notifySoc) {
          const notifTitle = `Auto-Quarantine Triggered: ${quarantinedAssetName ?? threat.targetAsset}`.slice(0, 160);
          const notifMessage = `Playbook "${match.rule.name}" isolated ${quarantinedAssetName ?? threat.targetAsset} following ${threat.severity} AI classification (${threat.mlModel}, ${threat.confidence}%).`.slice(0, 600);
          let notifId = `NOTIF-PB-${Date.now()}-${Math.floor(Math.random() * 100)}`;
          if (user && !user.isDemo && auth.currentUser) {
            try {
              const notifRef = await addDoc(collection(db, 'notifications'), {
                ownerId: uid,
                title: notifTitle,
                message: notifMessage,
                severity: 'Critical',
                category: 'Automated Playbook',
                read: false,
                createdAt: serverTimestamp(),
              });
              notifId = notifRef.id;
            } catch (err) {
              handleFirestoreError(err, OperationType.CREATE, 'notifications');
            }
          }
          const notif: AlertNotification = {
            id: notifId,
            ownerId: uid,
            title: notifTitle,
            message: notifMessage,
            severity: 'Critical',
            category: 'Automated Playbook',
            read: false,
            createdAt: nowIso,
          };
          setNotifications((prev) => [notif, ...prev]);
          emitWs('notification:created', notif);
          actionsTaken.push('SOC Alert Dispatched');
        }

        triggeredRuleIds.add(match.rule.id);
        if (!primaryRuleName) primaryRuleName = match.rule.name;

        const targetHostLabel = quarantinedAssetName ?? threat.targetAsset;
        const summary = buildPlaybookExecutionSummary({
          ruleName: match.rule.name,
          targetHost: targetHostLabel,
          actionsTaken,
          aiConfidence: threat.confidence,
          aiModel: threat.mlModel,
        });

        newRecords.push({
          id: `PBX-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          ruleId: match.rule.id,
          ruleName: match.rule.name,
          threatId: threat.id,
          threatTitle: threat.title,
          severity: threat.severity,
          aiModel: threat.mlModel,
          aiConfidence: threat.confidence,
          targetHost: targetHostLabel,
          quarantinedAssetId,
          quarantinedAssetName,
          incidentId,
          actionsTaken,
          outcome,
          summary,
          timestamp: nowIso,
        });
      }

      assetsRef.current = workingAssets;

      if (triggeredRuleIds.size > 0) {
        const nowIso = new Date().toISOString();
        setPlaybookRules((prev) =>
          prev.map((r) =>
            triggeredRuleIds.has(r.id)
              ? { ...r, triggerCount: r.triggerCount + 1, lastTriggeredAt: nowIso }
              : r
          )
        );
        setPlaybookExecutions((prev) => [...newRecords, ...prev].slice(0, 60));

        // Update threat record with playbook containment attribution
        const threatPatch: Partial<ThreatEvent> = {
          ...(threatWasBlocked ? { status: 'Blocked' as const } : {}),
          ...(primaryQuarantinedAssetName ? { quarantinedAssetName: primaryQuarantinedAssetName } : {}),
          ...(primaryRuleName ? { triggeredPlaybookName: primaryRuleName } : {}),
        };
        setThreats((prev) => prev.map((t) => (t.id === threat.id ? { ...t, ...threatPatch } : t)));
        if (threatWasBlocked && user && !user.isDemo && auth.currentUser && !threat.id.startsWith('THR-')) {
          try {
            await updateDoc(doc(db, 'threats', threat.id), {
              status: 'Blocked',
              updatedAt: serverTimestamp(),
            });
          } catch (err) {
            handleFirestoreError(err, OperationType.UPDATE, `threats/${threat.id}`);
          }
        }
      }

      return newRecords;
    },
    [user, emitWs, recordAudit]
  );

  const addThreat = useCallback(
    async (input: Omit<ThreatEvent, 'id' | 'ownerId' | 'timestamp'>): Promise<ThreatEvent> => {
      const uid = user?.uid ?? 'demo-operator';
      const nowIso = new Date().toISOString();
      let id = `THR-${Date.now().toString().slice(-5)}`;

      if (user && !user.isDemo && auth.currentUser) {
        try {
          const ref = await addDoc(collection(db, 'threats'), {
            ownerId: uid,
            title: input.title.slice(0, 180),
            category: input.category,
            severity: input.severity,
            dataState: input.dataState,
            sourceIp: input.sourceIp.slice(0, 64),
            targetAsset: input.targetAsset.slice(0, 128),
            region: input.region.slice(0, 64),
            countryCode: input.countryCode.slice(0, 8),
            confidence: input.confidence,
            status: input.status,
            mlModel: input.mlModel.slice(0, 80),
            evidenceSummary: input.evidenceSummary.slice(0, 2000),
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
          id = ref.id;
        } catch (err) {
          handleFirestoreError(err, OperationType.CREATE, 'threats');
        }
      }

      const created: ThreatEvent = { ...input, id, ownerId: uid, timestamp: nowIso };
      setThreats((prev) => [created, ...prev]);
      emitWs('threat:created', created);

      if (created.severity === 'Critical' || created.severity === 'High') {
        const notifTitle = `${created.severity} Threat: ${created.title}`.slice(0, 160);
        const notifMessage = `${created.category} from ${created.sourceIp} targeting ${created.targetAsset} (${created.dataState}).`.slice(0, 600);
        let notifId = `NOTIF-${Date.now()}`;

        if (user && !user.isDemo && auth.currentUser) {
          try {
            const notifRef = await addDoc(collection(db, 'notifications'), {
              ownerId: uid,
              title: notifTitle,
              message: notifMessage,
              severity: created.severity,
              category: created.category.slice(0, 64),
              read: false,
              createdAt: serverTimestamp(),
            });
            notifId = notifRef.id;
          } catch (err) {
            handleFirestoreError(err, OperationType.CREATE, 'notifications');
          }
        }

        const notif: AlertNotification = {
          id: notifId,
          ownerId: uid,
          title: notifTitle,
          message: notifMessage,
          severity: created.severity,
          category: created.category,
          read: false,
          createdAt: nowIso,
        };
        setNotifications((prev) => [notif, ...prev]);
        emitWs('notification:created', notif);

        // Push real-time critical/high security alert to matching enabled Slack webhooks
        const matchingHooks = webhooksRef.current.filter((w) =>
          shouldDispatchAlertToWebhook(w, created.severity, created.dataState)
        );
        if (matchingHooks.length > 0) {
          void fetch('/api/webhooks/dispatch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              webhooks: matchingHooks.map((w) => ({
                id: w.id,
                provider: w.provider,
                label: w.label,
                endpointUrl: w.endpointUrl,
              })),
              alert: {
                id: created.id,
                title: created.title,
                severity: created.severity,
                category: created.category,
                sourceIp: created.sourceIp,
                targetAsset: created.targetAsset,
                dataState: created.dataState,
                confidence: created.confidence,
                evidenceSummary: created.evidenceSummary,
                organizationName: settings.organizationName,
                timestamp: created.timestamp,
              },
            }),
          })
            .then((r) => (r.ok ? r.json() : null))
            .then((data: { deliveries?: WebhookDeliveryLog[] } | null) => {
              if (data?.deliveries?.length) {
                setWebhookDeliveries((prev) => [...data.deliveries!, ...prev].slice(0, 30));
                setWebhooks((prev) =>
                  prev.map((w) => {
                    const match = data.deliveries!.find((d) => d.webhookId === w.id);
                    return match
                      ? { ...w, lastDeliveredAt: match.timestamp, lastStatus: match.outcome }
                      : w;
                  })
                );
              }
            })
            .catch(() => {});
        }
      }

      // Immediately evaluate automated SOC playbooks for instant host quarantine
      const executions = await executePlaybooksForThreat(created);
      if (executions.length > 0) {
        const firstExec = executions[0];
        return {
          ...created,
          status: firstExec.actionsTaken.includes('Threat Blocked') ? 'Blocked' : created.status,
          quarantinedAssetName: firstExec.quarantinedAssetName,
          triggeredPlaybookName: firstExec.ruleName,
        };
      }

      return created;
    },
    [user, emitWs, settings.organizationName, executePlaybooksForThreat]
  );

  const updateThreat = useCallback(
    async (id: string, patch: Partial<ThreatEvent>) => {
      const existing = threatsRef.current.find((t) => t.id === id);
      const merged = existing ? { ...existing, ...patch } : undefined;
      setThreats((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)));
      if (user && !user.isDemo && auth.currentUser && !id.startsWith('THR-')) {
        try {
          const allowedPatch: Record<string, unknown> = { updatedAt: serverTimestamp() };
          if (patch.status) allowedPatch.status = patch.status;
          await updateDoc(doc(db, 'threats', id), allowedPatch);
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `threats/${id}`);
        }
      }

      // If Gemini AI explanation confirms a Critical classification and no playbook has fired yet, evaluate playbooks
      if (merged && patch.aiExplanation && !merged.triggeredPlaybookName) {
        const aiConfirmsCritical = /\bcritical\b/i.test(patch.aiExplanation.severityAssessment);
        const evaluatedThreat: ThreatEvent = aiConfirmsCritical
          ? { ...merged, severity: 'Critical' }
          : merged;
        if (aiConfirmsCritical && merged.severity !== 'Critical') {
          setThreats((prev) => prev.map((t) => (t.id === id ? { ...t, severity: 'Critical' } : t)));
        }
        await executePlaybooksForThreat(evaluatedThreat);
      }
    },
    [user, executePlaybooksForThreat]
  );

  const createIncident = useCallback(
    async (input: {
      title: string;
      description: string;
      severity: Severity;
      priority: IncidentPriority;
      assignee: string;
      sourceThreatId?: string;
      dataState?: 'LIVE' | 'ANALYZED' | 'DEMO';
      recommendedActions?: string[];
    }): Promise<SecurityIncident> => {
      const uid = user?.uid ?? 'demo-operator';
      const nowIso = new Date().toISOString();
      let id = `INC-${new Date().getFullYear()}-${String(incidents.length + 42).padStart(3, '0')}`;

      if (user && !user.isDemo && auth.currentUser) {
        try {
          const ref = await addDoc(collection(db, 'incidents'), {
            ownerId: uid,
            title: input.title.slice(0, 180),
            description: input.description.slice(0, 2000),
            severity: input.severity,
            priority: input.priority,
            status: 'New',
            assignee: input.assignee.slice(0, 120),
            sourceThreatId: (input.sourceThreatId || '').slice(0, 128),
            dataState: input.dataState ?? 'ANALYZED',
            notes: [],
            recommendedActions: (input.recommendedActions ?? []).slice(0, 10),
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
          id = ref.id;
        } catch (err) {
          handleFirestoreError(err, OperationType.CREATE, 'incidents');
        }
      }

      const inc: SecurityIncident = {
        id,
        ownerId: uid,
        title: input.title,
        description: input.description,
        severity: input.severity,
        priority: input.priority,
        status: 'New',
        assignee: input.assignee,
        sourceThreatId: input.sourceThreatId,
        dataState: input.dataState ?? 'ANALYZED',
        notes: [],
        recommendedActions: input.recommendedActions ?? [
          'Validate indicators against raw host and firewall telemetry.',
          'Isolate impacted accounts or endpoints if compromise is confirmed.',
        ],
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      setIncidents((prev) => [inc, ...prev]);
      emitWs('incident:updated', inc);
      await recordAudit('INCIDENT_CREATED', inc.id, 'Success', `Created ${inc.priority} incident: ${inc.title}`);
      return inc;
    },
    [user, incidents.length, emitWs, recordAudit]
  );

  const promoteThreatToIncident = useCallback(
    async (threat: ThreatEvent) => {
      const priority: IncidentPriority =
        threat.severity === 'Critical' ? 'P1' : threat.severity === 'High' ? 'P2' : threat.severity === 'Medium' ? 'P3' : 'P4';
      const inc = await createIncident({
        title: `Investigate: ${threat.title}`,
        description: `${threat.evidenceSummary} (Source: ${threat.sourceIp}, Target: ${threat.targetAsset}, Engine: ${threat.mlModel})`,
        severity: threat.severity,
        priority,
        assignee: user?.email ?? 'soc-analyst@xiphos.local',
        sourceThreatId: threat.id,
        dataState: threat.dataState,
        recommendedActions: threat.aiExplanation?.recommendedActions ?? [
          `Inspect raw logs on ${threat.targetAsset} around ${threat.timestamp}.`,
          `Evaluate blocking source IP ${threat.sourceIp} at perimeter firewall.`,
          'Correlate related authentication and network flows in Threat Hunting.',
        ],
      });
      await updateThreat(threat.id, { status: 'Investigating' });
      return inc;
    },
    [createIncident, updateThreat, user?.email]
  );

  const updateIncidentStatus = useCallback(
    async (id: string, status: IncidentStatus) => {
      const updatedAt = new Date().toISOString();
      const existing = incidentsRef.current.find((i) => i.id === id);
      const updatedInc = existing ? { ...existing, status, updatedAt } : undefined;
      setIncidents((prev) => prev.map((i) => (i.id === id ? { ...i, status, updatedAt } : i)));
      if (updatedInc) emitWs('incident:updated', updatedInc);
      if (user && !user.isDemo && auth.currentUser && !id.startsWith('INC-')) {
        try {
          await updateDoc(doc(db, 'incidents', id), { status, updatedAt: serverTimestamp() });
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `incidents/${id}`);
        }
      }
      await recordAudit('INCIDENT_STATUS_UPDATED', id, 'Success', `Transitioned incident status to ${status}.`);
    },
    [user, emitWs, recordAudit]
  );

  const updateIncidentDetails = useCallback(
    async (id: string, patch: Partial<SecurityIncident>) => {
      const updatedAt = new Date().toISOString();
      setIncidents((prev) => prev.map((i) => (i.id === id ? { ...i, ...patch, updatedAt } : i)));
      if (user && !user.isDemo && auth.currentUser && !id.startsWith('INC-')) {
        try {
          const allowed: Record<string, unknown> = { updatedAt: serverTimestamp() };
          if (patch.priority) allowed.priority = patch.priority;
          if (patch.assignee) allowed.assignee = patch.assignee.slice(0, 120);
          if (patch.status) allowed.status = patch.status;
          await updateDoc(doc(db, 'incidents', id), allowed);
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `incidents/${id}`);
        }
      }
    },
    [user]
  );

  const addIncidentNote = useCallback(
    async (id: string, content: string) => {
      if (!content.trim() || !user) return;
      const note = {
        id: `note-${Date.now()}`,
        author: user.email,
        content: content.trim().slice(0, 800),
        timestamp: new Date().toISOString(),
      };
      const existing = incidentsRef.current.find((i) => i.id === id);
      const nextNotes = [...(existing?.notes ?? []), note].slice(-20);
      setIncidents((prev) =>
        prev.map((i) => (i.id === id ? { ...i, notes: nextNotes, updatedAt: note.timestamp } : i))
      );
      if (!user.isDemo && auth.currentUser && !id.startsWith('INC-')) {
        try {
          await updateDoc(doc(db, 'incidents', id), { notes: nextNotes, updatedAt: serverTimestamp() });
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `incidents/${id}`);
        }
      }
      await recordAudit('INCIDENT_NOTE_ADDED', id, 'Success', 'Appended investigation note.');
    },
    [user, recordAudit]
  );

  const executeContainmentAction = useCallback(
    async (id: string, actionLabel: string) => {
      if (user?.role !== 'Administrator') {
        await recordAudit('CONTAINMENT_BLOCKED', id, 'Denied', `Role ${user?.role} lacks Administrator privilege.`);
        throw new Error('Administrator role is required to trigger containment actions.');
      }
      const updatedAt = new Date().toISOString();
      setIncidents((prev) =>
        prev.map((i) =>
          i.id === id
            ? {
                ...i,
                status: 'Mitigating',
                containmentStatus: `Executed: ${actionLabel} (${new Date().toLocaleTimeString()})`,
                updatedAt,
              }
            : i
        )
      );
      if (!user.isDemo && auth.currentUser && !id.startsWith('INC-')) {
        try {
          await updateDoc(doc(db, 'incidents', id), {
            status: 'Mitigating',
            updatedAt: serverTimestamp(),
          });
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `incidents/${id}`);
        }
      }
      await recordAudit('CONTAINMENT_EXECUTED', id, 'Success', `Administrator executed: ${actionLabel}`);
    },
    [user, recordAudit]
  );

  const addAsset = useCallback(
    async (input: Omit<AuthorizedAsset, 'id' | 'ownerId' | 'lastScannedAt'>): Promise<AuthorizedAsset> => {
      const uid = user?.uid ?? 'demo-operator';
      const nowIso = new Date().toISOString();
      let id = `AST-${Date.now().toString().slice(-4)}`;
      if (user && !user.isDemo && auth.currentUser) {
        try {
          const ref = await addDoc(collection(db, 'assets'), {
            ownerId: uid,
            name: input.name.slice(0, 120),
            assetType: input.assetType,
            ipOrHost: input.ipOrHost.slice(0, 255),
            osOrStack: input.osOrStack.slice(0, 120),
            criticality: input.criticality,
            authorized: input.authorized,
            openVulnerabilities: input.openVulnerabilities,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
          id = ref.id;
        } catch (err) {
          handleFirestoreError(err, OperationType.CREATE, 'assets');
        }
      }
      const createdAsset: AuthorizedAsset = {
        ...input,
        id,
        ownerId: uid,
        lastScannedAt: nowIso,
        quarantineStatus: input.quarantineStatus ?? 'Online',
      };
      assetsRef.current = [createdAsset, ...assetsRef.current];
      setAssets((prev) => [createdAsset, ...prev]);
      await recordAudit('ASSET_REGISTERED', input.name, 'Success', `Added authorized ${input.assetType} (${input.ipOrHost}).`);
      return createdAsset;
    },
    [user, recordAudit]
  );

  const quarantineAsset = useCallback(
    async (
      assetId: string,
      reason: string,
      meta?: { ruleId?: string; ruleName?: string; threatId?: string }
    ) => {
      if (user?.role === 'Viewer') {
        await recordAudit('ASSET_QUARANTINE_DENIED', assetId, 'Denied', 'Viewer role cannot quarantine assets.');
        throw new Error('Administrator or Security Analyst role is required to quarantine host assets.');
      }
      const target = assetsRef.current.find((a) => a.id === assetId);
      if (!target) return;
      const nowIso = new Date().toISOString();
      const qState: PersistedQuarantineState = {
        quarantineStatus: 'Quarantined',
        quarantinedAt: nowIso,
        quarantineReason: reason.trim() || 'Manual SOC host containment executed.',
        quarantinedByRuleId: meta?.ruleId,
        quarantinedByRuleName: meta?.ruleName ?? 'Manual SOC Containment',
        quarantinedByThreatId: meta?.threatId,
      };
      const updated: AuthorizedAsset = { ...target, ...qState };
      assetsRef.current = assetsRef.current.map((a) => (a.id === assetId ? updated : a));
      setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));
      setQuarantineMap((prev) => ({
        ...prev,
        [target.id]: qState,
        [normalizeHostIdentifier(target.name)]: qState,
        [normalizeHostIdentifier(target.ipOrHost)]: qState,
      }));
      await recordAudit(
        'ASSET_QUARANTINED',
        target.name,
        'Success',
        `Host ${target.name} (${target.ipOrHost}) quarantined: ${qState.quarantineReason}`
      );
    },
    [user?.role, recordAudit]
  );

  const releaseAssetQuarantine = useCallback(
    async (assetId: string) => {
      if (user?.role === 'Viewer') {
        await recordAudit('ASSET_RELEASE_DENIED', assetId, 'Denied', 'Viewer role cannot release quarantined assets.');
        throw new Error('Administrator or Security Analyst role is required to release quarantined assets.');
      }
      const target = assetsRef.current.find((a) => a.id === assetId);
      if (!target) return;
      const updated: AuthorizedAsset = {
        ...target,
        quarantineStatus: 'Online',
        quarantinedAt: undefined,
        quarantineReason: undefined,
        quarantinedByRuleId: undefined,
        quarantinedByRuleName: undefined,
        quarantinedByThreatId: undefined,
      };
      assetsRef.current = assetsRef.current.map((a) => (a.id === assetId ? updated : a));
      setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));
      setQuarantineMap((prev) => {
        const next = { ...prev };
        delete next[target.id];
        delete next[normalizeHostIdentifier(target.name)];
        delete next[normalizeHostIdentifier(target.ipOrHost)];
        return next;
      });
      await recordAudit(
        'ASSET_QUARANTINE_RELEASED',
        target.name,
        'Success',
        `Released host ${target.name} (${target.ipOrHost}) from network quarantine back to Online status.`
      );
    },
    [user?.role, recordAudit]
  );

  const removeAsset = useCallback(
    async (id: string) => {
      const target = assetsRef.current.find((a) => a.id === id);
      assetsRef.current = assetsRef.current.filter((a) => a.id !== id);
      setAssets((prev) => prev.filter((a) => a.id !== id));
      if (target) {
        setQuarantineMap((prev) => {
          const next = { ...prev };
          delete next[target.id];
          delete next[normalizeHostIdentifier(target.name)];
          delete next[normalizeHostIdentifier(target.ipOrHost)];
          return next;
        });
      }
      if (user && !user.isDemo && auth.currentUser && !id.startsWith('AST-')) {
        try {
          await deleteDoc(doc(db, 'assets', id));
        } catch (err) {
          handleFirestoreError(err, OperationType.DELETE, `assets/${id}`);
        }
      }
      await recordAudit('ASSET_REMOVED', target?.name ?? id, 'Success', 'Removed asset from authorized monitoring inventory.');
    },
    [user, recordAudit]
  );

  const mergeNetworkFlows = useCallback((flows: NetworkFlow[]) => {
    setNetworkFlows((prev) => [...flows, ...prev].slice(0, 400));
  }, []);

  const addMalwareReport = useCallback(
    (report: MalwareReport) => {
      setMalwareReports((prev) => [report, ...prev]);
      recordAudit('MALWARE_SCAN_COMPLETED', report.fileName, 'Success', `Risk: ${report.riskLevel} (${report.riskScore}/100)`);
    },
    [recordAudit]
  );

  const addPhishingReport = useCallback(
    (report: PhishingReport) => {
      setPhishingReports((prev) => [report, ...prev]);
      recordAudit('PHISHING_URL_ANALYZED', report.normalizedDomain, 'Success', `Verdict: ${report.classification} (${report.riskScore}/100)`);
    },
    [recordAudit]
  );

  const markNotificationRead = useCallback(
    async (id: string) => {
      setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, read: true } : n)));
      if (user && !user.isDemo && auth.currentUser && !id.startsWith('NOTIF-')) {
        try {
          await updateDoc(doc(db, 'notifications', id), { read: true });
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `notifications/${id}`);
        }
      }
    },
    [user]
  );

  const markAllNotificationsRead = useCallback(async () => {
    const unreadFirestoreIds = notificationsRef.current
      .filter((n) => !n.read && !n.id.startsWith('NOTIF-'))
      .map((n) => n.id);
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    if (user && !user.isDemo && auth.currentUser && unreadFirestoreIds.length > 0) {
      await Promise.all(
        unreadFirestoreIds.map((nid) =>
          updateDoc(doc(db, 'notifications', nid), { read: true }).catch((err) =>
            handleFirestoreError(err, OperationType.UPDATE, `notifications/${nid}`)
          )
        )
      );
    }
  }, [user]);

  const saveSettings = useCallback(
    async (next: Partial<PlatformSettings>) => {
      const merged: PlatformSettings = {
        ...settings,
        ...next,
        ownerId: user?.uid ?? settings.ownerId,
        updatedAt: new Date().toISOString(),
      };
      setSettings(merged);
      if (user && !user.isDemo && auth.currentUser) {
        try {
          await setDoc(doc(db, 'settings', user.uid), {
            ownerId: user.uid,
            organizationName: merged.organizationName.slice(0, 120),
            anomalyThreshold: merged.anomalyThreshold,
            retentionDays: merged.retentionDays,
            emailAlertsEnabled: merged.emailAlertsEnabled,
            alertEmail: merged.alertEmail.slice(0, 254),
            updatedAt: serverTimestamp(),
          });
        } catch (err) {
          handleFirestoreError(err, OperationType.WRITE, `settings/${user.uid}`);
        }
      }
      await recordAudit('SETTINGS_UPDATED', 'Platform Configuration', 'Success', 'Updated detection thresholds and retention settings.');
    },
    [settings, user, recordAudit]
  );

  const updateManagedUserRole = useCallback(
    async (uid: string, role: UserRole) => {
      if (user?.role !== 'Administrator') return;
      setManagedUsers((prev) => prev.map((u) => (u.uid === uid ? { ...u, role } : u)));
      if (!user.isDemo && auth.currentUser && uid !== 'demo-operator') {
        try {
          await updateDoc(doc(db, 'users', uid), { role, updatedAt: serverTimestamp() });
        } catch (err) {
          handleFirestoreError(err, OperationType.UPDATE, `users/${uid}`);
        }
      }
      await recordAudit('RBAC_ROLE_CHANGED', uid, 'Success', `Assigned role ${role}.`);
    },
    [user, recordAudit]
  );

  const addWebhook = useCallback(
    async (input: {
      provider: WebhookProvider;
      label: string;
      endpointUrl: string;
      minSeverity: 'Critical' | 'High';
      includeDemoEvents: boolean;
    }): Promise<WebhookChannelConfig> => {
      if (user?.role !== 'Administrator') {
        await recordAudit('WEBHOOK_CONFIG_DENIED', input.label, 'Denied', 'Administrator role required.');
        throw new Error('Administrator role is required to configure alert webhooks.');
      }
      const validation = validateWebhookTarget(input.provider, input.endpointUrl);
      if (!validation.valid || !validation.normalizedUrl) {
        throw new Error(validation.error || 'Invalid webhook configuration.');
      }
      const created: WebhookChannelConfig = {
        id: `WHK-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        provider: input.provider,
        label: input.label.trim().slice(0, 80) || 'Slack Alert Channel',
        endpointUrl: validation.normalizedUrl,
        enabled: true,
        minSeverity: input.minSeverity,
        includeDemoEvents: input.includeDemoEvents,
        createdAt: new Date().toISOString(),
      };
      setWebhooks((prev) => [created, ...prev]);
      const masked = maskWebhookSecret(created.endpointUrl);
      await recordAudit(
        'WEBHOOK_CONFIGURED',
        `SLACK · ${created.label}`,
        'Success',
        `Added ${created.minSeverity}+ Slack webhook (${masked}).`
      );
      return created;
    },
    [user?.role, recordAudit]
  );

  const toggleWebhook = useCallback(
    async (id: string) => {
      if (user?.role !== 'Administrator') return;
      const existing = webhooksRef.current.find((w) => w.id === id);
      if (!existing) return;
      const nextState = !existing.enabled;
      setWebhooks((prev) =>
        prev.map((w) => (w.id === id ? { ...w, enabled: nextState } : w))
      );
      await recordAudit(
        'WEBHOOK_TOGGLED',
        existing.label,
        'Success',
        `${nextState ? 'Enabled' : 'Paused'} real-time Slack webhook alert delivery.`
      );
    },
    [user?.role, recordAudit]
  );

  const removeWebhook = useCallback(
    async (id: string) => {
      if (user?.role !== 'Administrator') return;
      const target = webhooksRef.current.find((w) => w.id === id);
      setWebhooks((prev) => prev.filter((w) => w.id !== id));
      await recordAudit(
        'WEBHOOK_REMOVED',
        target?.label ?? id,
        'Success',
        'Removed Slack webhook channel.'
      );
    },
    [user?.role, recordAudit]
  );

  const testWebhook = useCallback(
    async (id: string): Promise<WebhookDeliveryLog> => {
      if (user?.role !== 'Administrator') {
        throw new Error('Administrator role is required to test webhook delivery.');
      }
      const target = webhooksRef.current.find((w) => w.id === id);
      if (!target) {
        throw new Error('Webhook channel not found.');
      }
      const resp = await fetch('/api/webhooks/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          webhook: {
            id: target.id,
            provider: target.provider,
            label: target.label,
            endpointUrl: target.endpointUrl,
          },
          organizationName: settings.organizationName,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.delivery) {
        throw new Error(data.error || 'Webhook test request failed.');
      }
      const delivery = data.delivery as WebhookDeliveryLog;
      setWebhookDeliveries((prev) => [delivery, ...prev].slice(0, 30));
      setWebhooks((prev) =>
        prev.map((w) =>
          w.id === target.id
            ? { ...w, lastDeliveredAt: delivery.timestamp, lastStatus: delivery.outcome }
            : w
        )
      );
      await recordAudit(
        'WEBHOOK_TEST_SENT',
        `SLACK · ${target.label}`,
        delivery.outcome === 'Delivered' ? 'Success' : 'Warning',
        `${delivery.message} (${delivery.latencyMs}ms)`
      );
      return delivery;
    },
    [user?.role, settings.organizationName, recordAudit]
  );

  const addPlaybookRule = useCallback(
    async (input: PlaybookRuleInput): Promise<PlaybookRule> => {
      if (user?.role === 'Viewer') {
        await recordAudit('PLAYBOOK_RULE_DENIED', input.name, 'Denied', 'Viewer role cannot configure SOC playbooks.');
        throw new Error('Administrator or Security Analyst role is required to create SOC playbook rules.');
      }
      const validation = validatePlaybookRuleInput(input);
      if (!validation.valid) {
        throw new Error(validation.error || 'Invalid SOC playbook rule configuration.');
      }
      const created: PlaybookRule = {
        ...input,
        name: input.name.trim(),
        description: input.description.trim(),
        id: `PB-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        enabled: true,
        triggerCount: 0,
        createdAt: new Date().toISOString(),
      };
      playbooksRef.current = [created, ...playbooksRef.current];
      setPlaybookRules((prev) => [created, ...prev]);
      await recordAudit(
        'PLAYBOOK_RULE_CREATED',
        created.name,
        'Success',
        `Activated automated playbook (${created.minSeverity}+, >=${created.minConfidence}% AI confidence, host quarantine: ${created.actions.quarantineHost ? 'ON' : 'OFF'}).`
      );
      return created;
    },
    [user?.role, recordAudit]
  );

  const togglePlaybookRule = useCallback(
    async (id: string) => {
      if (user?.role === 'Viewer') return;
      const existing = playbooksRef.current.find((r) => r.id === id);
      if (!existing) return;
      const nextEnabled = !existing.enabled;
      playbooksRef.current = playbooksRef.current.map((r) =>
        r.id === id ? { ...r, enabled: nextEnabled } : r
      );
      setPlaybookRules((prev) =>
        prev.map((r) => (r.id === id ? { ...r, enabled: nextEnabled } : r))
      );
      await recordAudit(
        'PLAYBOOK_RULE_TOGGLED',
        existing.name,
        'Success',
        `${nextEnabled ? 'Enabled' : 'Paused'} automated SOC playbook rule.`
      );
    },
    [user?.role, recordAudit]
  );

  const removePlaybookRule = useCallback(
    async (id: string) => {
      if (user?.role === 'Viewer') return;
      const target = playbooksRef.current.find((r) => r.id === id);
      playbooksRef.current = playbooksRef.current.filter((r) => r.id !== id);
      setPlaybookRules((prev) => prev.filter((r) => r.id !== id));
      await recordAudit(
        'PLAYBOOK_RULE_REMOVED',
        target?.name ?? id,
        'Success',
        'Deleted automated SOC playbook rule.'
      );
    },
    [user?.role, recordAudit]
  );

  const simulateCriticalAiThreatForHost = useCallback(
    async (targetHost?: string): Promise<ThreatEvent> => {
      const onlineAsset = assetsRef.current.find((a) => a.quarantineStatus !== 'Quarantined');
      const resolvedTarget =
        (targetHost ?? '').trim() || onlineAsset?.name || 'fin-filesrv-02.corp';
      return addThreat({
        title: `Critical AI Classification: Ransomware & Credential Dumping on ${resolvedTarget}`,
        category: 'Ransomware',
        severity: 'Critical',
        dataState: 'ANALYZED',
        sourceIp: '198.51.100.74',
        targetAsset: resolvedTarget,
        region: 'North America',
        countryCode: 'US',
        confidence: 96,
        status: 'Active',
        mlModel: 'XIPHOS Behavioral AI Ensemble',
        evidenceSummary: `AI threat classifier detected rapid shadow-copy deletion and LSASS memory access targeting ${resolvedTarget} with 96% confidence.`,
      });
    },
    [addThreat]
  );

  const triggerSimulatedThreatEvent = useCallback(async () => {
    const onlineAsset = assetsRef.current.find((a) => a.quarantineStatus !== 'Quarantined');
    const defaultHost = onlineAsset?.name ?? 'fin-filesrv-02.corp';
    const templates: Array<{
      title: string;
      category: ThreatCategory;
      severity: Severity;
      sourceIp: string;
      targetAsset: string;
      region: string;
      countryCode: string;
      mlModel: string;
      evidenceSummary: string;
    }> = [
      {
        title: 'Suspicious PowerShell Encoded Command Execution',
        category: 'Malware',
        severity: 'Critical',
        sourceIp: '198.51.100.91',
        targetAsset: defaultHost,
        region: 'Europe',
        countryCode: 'DE',
        mlModel: 'Behavioral Anomaly Engine',
        evidenceSummary: 'Simulated SOC drill: Base64-encoded PowerShell invocation attempting outbound HTTPS beacon.',
      },
      {
        title: 'Impossible Travel Identity Login Anomaly',
        category: 'Unauthorized Access',
        severity: 'High',
        sourceIp: '203.0.113.17',
        targetAsset: 'portal.xiphos-corp.example',
        region: 'Asia-Pacific',
        countryCode: 'JP',
        mlModel: 'Isolation Forest',
        evidenceSummary: 'Simulated SOC drill: Successful token authentication from two continents within 14 minutes.',
      },
      {
        title: 'High-Rate DNS Tunneling Beacon Sequence',
        category: 'Data Exfiltration',
        severity: 'High',
        sourceIp: '10.24.8.19',
        targetAsset: 'analytics-db-prod',
        region: 'North America',
        countryCode: 'US',
        mlModel: 'Statistical Z-Score Detector',
        evidenceSummary: 'Simulated SOC drill: 184 high-entropy TXT queries to newly observed subdomain within 60 seconds.',
      },
    ];
    const pick = templates[Math.floor(Math.random() * templates.length)];
    await addThreat({
      ...pick,
      dataState: 'DEMO',
      confidence: 88 + Math.floor(Math.random() * 10),
      status: 'Active',
    });
  }, [addThreat]);

  const healthScore = useMemo(
    () =>
      calculateSecurityHealthScore({
        threats,
        incidents,
        vulnerabilities,
        assets,
      }),
    [threats, incidents, vulnerabilities, assets]
  );

  return (
    <XiphosContext.Provider
      value={{
        user,
        authReady,
        wsConnected,
        activeNav,
        setActiveNav,
        globalSearch,
        setGlobalSearch,
        threats,
        incidents,
        assets,
        vulnerabilities,
        networkFlows,
        malwareReports,
        phishingReports,
        notifications,
        auditLogs,
        settings,
        integrations,
        healthScore,
        managedUsers,
        webhooks,
        webhookDeliveries,
        playbookRules,
        playbookExecutions,
        enterDemoSession,
        signOutSession,
        addThreat,
        updateThreat,
        promoteThreatToIncident,
        createIncident,
        updateIncidentStatus,
        updateIncidentDetails,
        addIncidentNote,
        executeContainmentAction,
        addAsset,
        removeAsset,
        quarantineAsset,
        releaseAssetQuarantine,
        setVulnerabilities,
        mergeNetworkFlows,
        addMalwareReport,
        addPhishingReport,
        markNotificationRead,
        markAllNotificationsRead,
        saveSettings,
        updateManagedUserRole,
        recordAudit,
        triggerSimulatedThreatEvent,
        addWebhook,
        toggleWebhook,
        removeWebhook,
        testWebhook,
        addPlaybookRule,
        togglePlaybookRule,
        removePlaybookRule,
        simulateCriticalAiThreatForHost,
      }}
    >
      {children}
    </XiphosContext.Provider>
  );
};

export function useXiphos() {
  const ctx = useContext(XiphosContext);
  if (!ctx) throw new Error('useXiphos must be used within XiphosProvider');
  return ctx;
}
