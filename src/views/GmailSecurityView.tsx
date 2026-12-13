import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Ban,
  CheckCircle2,
  FileWarning,
  Filter,
  Inbox,
  Link2,
  Mail,
  MailOpen,
  Paperclip,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { GoogleSignInButton } from '../components/GoogleSignInButton';
import { useXiphos } from '../context/XiphosContext';
import {
  clearGoogleAccessToken,
  connectGmailWithGoogle,
  subscribeGoogleAccessToken,
} from '../lib/firebase';
import {
  createBlockSenderFilter,
  createGmailDraft,
  deleteGmailMessagePermanently,
  ensureQuarantineLabel,
  getGmailProfile,
  GmailAuthExpiredError,
  listGmailFilters,
  listGmailLabels,
  listGmailMessages,
  modifyGmailMessageLabels,
  sendGmailMessage,
  trashGmailMessage,
  type GmailFilter,
  type GmailLabel,
  type GmailProfile,
} from '../lib/gmailClient';
import {
  analyzeGmailMessage,
  extractEmailAddress,
  type GmailThreatAnalysis,
  type ParsedGmailMessage,
} from '../engine/gmailThreatAnalyzer';

type GmailTab = 'inbox' | 'compose' | 'filters';

interface PendingConfirmation {
  title: string;
  description: string;
  details: string[];
  confirmLabel: string;
  destructive?: boolean;
  onConfirm: () => Promise<void>;
}

const verdictStyle = (verdict: GmailThreatAnalysis['verdict']) => {
  if (verdict === 'Malicious') return 'bg-red-50 text-[#B91C1C] border-red-200';
  if (verdict === 'Suspicious') return 'bg-amber-50 text-[#B45309] border-amber-200';
  return 'bg-emerald-50 text-[#15803D] border-emerald-200';
};

const authBadgeStyle = (status: 'pass' | 'fail' | 'softfail' | 'unknown') => {
  if (status === 'pass') return 'bg-emerald-50 text-[#15803D] border-emerald-200';
  if (status === 'fail') return 'bg-red-50 text-[#B91C1C] border-red-200';
  if (status === 'softfail') return 'bg-amber-50 text-[#B45309] border-amber-200';
  return 'bg-[#FAF8F1] text-[#5C5344] border-[#E5DAC0]';
};

export const GmailSecurityView: React.FC = () => {
  const {
    user,
    threats,
    incidents,
    addThreat,
    createIncident,
    recordAudit,
    setActiveNav,
  } = useXiphos();

  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [needsAuth, setNeedsAuth] = useState(true);
  const [connecting, setConnecting] = useState(false);

  const [activeTab, setActiveTab] = useState<GmailTab>('inbox');
  const [profile, setProfile] = useState<GmailProfile | null>(null);
  const [labels, setLabels] = useState<GmailLabel[]>([]);
  const [filters, setFilters] = useState<GmailFilter[]>([]);
  const [messages, setMessages] = useState<ParsedGmailMessage[]>([]);
  const [selectedMessageId, setSelectedMessageId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedLabelId, setSelectedLabelId] = useState<string>('INBOX');
  const [loadingMailbox, setLoadingMailbox] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Compose & Alert Dispatch state
  const [composeTo, setComposeTo] = useState('');
  const [composeCc, setComposeCc] = useState('');
  const [composeSubject, setComposeSubject] = useState('');
  const [composeBody, setComposeBody] = useState('');

  // Block-sender filter input
  const [newBlockSender, setNewBlockSender] = useState('');

  // Mandatory explicit confirmation dialog for all mutating/destructive Gmail operations
  const [pendingConfirmation, setPendingConfirmation] = useState<PendingConfirmation | null>(null);

  useEffect(() => {
    return subscribeGoogleAccessToken((token) => {
      setAccessToken(token);
      setNeedsAuth(!token);
    });
  }, []);

  const handleApiError = useCallback((err: unknown) => {
    if (err instanceof GmailAuthExpiredError) {
      clearGoogleAccessToken();
      setNeedsAuth(true);
      setError(err.message);
      return;
    }
    setError(err instanceof Error ? err.message : 'Gmail request failed.');
  }, []);

  const loadMailbox = useCallback(
    async (tokenOverride?: string, queryOverride?: string, labelOverride?: string) => {
      const token = tokenOverride ?? accessToken;
      if (!token) {
        setNeedsAuth(true);
        return;
      }

      setLoadingMailbox(true);
      setError(null);
      try {
        const q = queryOverride !== undefined ? queryOverride : searchQuery;
        const lbl = labelOverride !== undefined ? labelOverride : selectedLabelId;
        const [prof, lbls, msgs, flts] = await Promise.all([
          getGmailProfile(token),
          listGmailLabels(token),
          listGmailMessages(token, {
            q: q.trim() || undefined,
            labelIds: lbl && lbl !== 'ALL' ? [lbl] : undefined,
            maxResults: 15,
          }),
          listGmailFilters(token).catch(() => [] as GmailFilter[]),
        ]);

        setProfile(prof);
        setLabels(lbls);
        setMessages(msgs);
        setFilters(flts);
        setSelectedMessageId((prev) =>
          prev && msgs.some((m) => m.id === prev) ? prev : msgs[0]?.id ?? null
        );
      } catch (err) {
        handleApiError(err);
      } finally {
        setLoadingMailbox(false);
      }
    },
    [accessToken, searchQuery, selectedLabelId, handleApiError]
  );

  useEffect(() => {
    if (accessToken) {
      void loadMailbox(accessToken);
    } else {
      setProfile(null);
      setMessages([]);
      setLabels([]);
      setFilters([]);
      setSelectedMessageId(null);
    }
    // Only trigger automatic fetch when accessToken changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken]);

  const handleConnectGmail = async () => {
    setConnecting(true);
    setError(null);
    setNotice(null);
    try {
      const result = await connectGmailWithGoogle();
      setAccessToken(result.accessToken);
      setNeedsAuth(false);
      await recordAudit(
        'Connect Gmail Workspace',
        result.user.email ?? 'Gmail Account',
        'Success',
        'Authorized Gmail API access via Google Sign-In.'
      );
    } catch (err) {
      const code = (err as { code?: string })?.code ?? '';
      if (code === 'auth/popup-closed-by-user') {
        setError('Google sign-in popup was closed before completing authorization.');
      } else {
        setError(err instanceof Error ? err.message : 'Unable to connect Gmail account.');
      }
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnectGmail = () => {
    clearGoogleAccessToken();
    setProfile(null);
    setMessages([]);
    setLabels([]);
    setFilters([]);
    setSelectedMessageId(null);
    setNotice('Gmail session token cleared from memory.');
  };

  const analyzedMessages = useMemo(
    () =>
      messages.map((message) => ({
        message,
        analysis: analyzeGmailMessage(message),
      })),
    [messages]
  );

  const selectedEntry = useMemo(
    () => analyzedMessages.find((item) => item.message.id === selectedMessageId) ?? null,
    [analyzedMessages, selectedMessageId]
  );

  const flaggedCount = useMemo(
    () => analyzedMessages.filter((item) => item.analysis.verdict !== 'Safe').length,
    [analyzedMessages]
  );

  const maliciousCount = useMemo(
    () => analyzedMessages.filter((item) => item.analysis.verdict === 'Malicious').length,
    [analyzedMessages]
  );

  const executeConfirmedAction = async () => {
    if (!pendingConfirmation) return;
    setActionBusy(true);
    setError(null);
    setNotice(null);
    try {
      await pendingConfirmation.onConfirm();
      setPendingConfirmation(null);
    } catch (err) {
      setPendingConfirmation(null);
      handleApiError(err);
    } finally {
      setActionBusy(false);
    }
  };

  const handleEscalateEmailToThreat = async (
    msg: ParsedGmailMessage,
    analysis: GmailThreatAnalysis
  ) => {
    setActionBusy(true);
    setError(null);
    setNotice(null);
    try {
      const senderAddr = extractEmailAddress(msg.from) || msg.from;
      await addThreat({
        title: `Email Threat: ${msg.subject.slice(0, 90)}`,
        category: analysis.indicators.some((i) => i.label.includes('Attachment'))
          ? 'Malware'
          : 'Phishing',
        severity: analysis.severity,
        dataState: 'LIVE',
        sourceIp: senderAddr,
        targetAsset: profile?.emailAddress || msg.to || 'Gmail Mailbox',
        region: 'Global',
        countryCode: 'US',
        confidence: Math.max(55, analysis.riskScore),
        status: 'Investigating',
        mlModel: 'XIPHOS Gmail Threat Engine',
        evidenceSummary:
          analysis.indicators.map((i) => i.label).join('; ') ||
          `Escalated from Gmail inspection (Risk ${analysis.riskScore}/100).`,
      });
      setNotice('Email escalated to XIPHOS Live Threat Feed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to escalate threat.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleCreateIncidentFromEmail = async (
    msg: ParsedGmailMessage,
    analysis: GmailThreatAnalysis
  ) => {
    setActionBusy(true);
    setError(null);
    setNotice(null);
    try {
      await createIncident({
        title: `Gmail Security Incident: ${msg.subject.slice(0, 80)}`,
        description: `Sender: ${msg.from}\nRisk Score: ${analysis.riskScore}/100 (${analysis.verdict})\nSPF: ${analysis.spfStatus} | DKIM: ${analysis.dkimStatus} | DMARC: ${analysis.dmarcStatus}\nIndicators: ${
          analysis.indicators.map((i) => i.label).join(', ') || 'Manual escalation'
        }`,
        severity: analysis.severity,
        priority: analysis.severity === 'Critical' ? 'P1' : analysis.severity === 'High' ? 'P2' : 'P3',
        assignee: user?.displayName || 'SOC Analyst',
        dataState: 'LIVE',
        recommendedActions: analysis.recommendedActions,
      });
      setNotice('SOC Incident created from Gmail message.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create incident.');
    } finally {
      setActionBusy(false);
    }
  };

  const requestQuarantineEmail = (msg: ParsedGmailMessage) => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    setPendingConfirmation({
      title: 'Quarantine Email in Gmail?',
      description:
        'This will apply the "XIPHOS-Quarantine" label (creating it if needed) and remove this email from your Inbox.',
      details: [
        `Subject: ${msg.subject}`,
        `From: ${msg.from}`,
        'Affected messages: 1',
      ],
      confirmLabel: 'Confirm Quarantine',
      onConfirm: async () => {
        const label = await ensureQuarantineLabel(accessToken);
        await modifyGmailMessageLabels(accessToken, msg.id, {
          addLabelIds: [label.id],
          removeLabelIds: ['INBOX'],
        });
        await recordAudit(
          'Quarantine Gmail Message',
          msg.subject,
          'Success',
          `Applied XIPHOS-Quarantine label and archived message ${msg.id}.`
        );
        setNotice(`Quarantined "${msg.subject}" under XIPHOS-Quarantine.`);
        await loadMailbox(accessToken);
      },
    });
  };

  const requestToggleReadState = (msg: ParsedGmailMessage) => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    const markingRead = msg.unread;
    setPendingConfirmation({
      title: markingRead ? 'Mark Email as Read?' : 'Mark Email as Unread?',
      description: `This will update the read status of the selected message in your Gmail mailbox.`,
      details: [
        `Subject: ${msg.subject}`,
        `From: ${msg.from}`,
        `Change: ${markingRead ? 'Remove UNREAD label' : 'Add UNREAD label'}`,
      ],
      confirmLabel: markingRead ? 'Mark as Read' : 'Mark as Unread',
      onConfirm: async () => {
        await modifyGmailMessageLabels(
          accessToken,
          msg.id,
          markingRead ? { removeLabelIds: ['UNREAD'] } : { addLabelIds: ['UNREAD'] }
        );
        setNotice(markingRead ? 'Message marked as read.' : 'Message marked as unread.');
        await loadMailbox(accessToken);
      },
    });
  };

  const requestTrashEmail = (msg: ParsedGmailMessage) => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    setPendingConfirmation({
      title: 'Move Email to Gmail Trash?',
      description: 'This will move the selected message out of your inbox and into Gmail Trash.',
      details: [
        `Subject: ${msg.subject}`,
        `From: ${msg.from}`,
        'Affected messages: 1',
      ],
      confirmLabel: 'Move to Trash',
      destructive: true,
      onConfirm: async () => {
        await trashGmailMessage(accessToken, msg.id);
        await recordAudit('Trash Gmail Message', msg.subject, 'Success', `Moved message ${msg.id} to Trash.`);
        setNotice(`Moved "${msg.subject}" to Gmail Trash.`);
        await loadMailbox(accessToken);
      },
    });
  };

  const requestPermanentDeleteEmail = (msg: ParsedGmailMessage) => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    setPendingConfirmation({
      title: 'Permanently Delete Email?',
      description:
        'This will permanently erase the message from your Gmail account immediately. This action cannot be undone.',
      details: [
        `Subject: ${msg.subject}`,
        `From: ${msg.from}`,
        'Affected messages: 1 (irreversible)',
      ],
      confirmLabel: 'Delete Permanently',
      destructive: true,
      onConfirm: async () => {
        await deleteGmailMessagePermanently(accessToken, msg.id);
        await recordAudit(
          'Delete Gmail Message',
          msg.subject,
          'Warning',
          `Permanently deleted message ${msg.id}.`
        );
        setNotice(`Permanently deleted "${msg.subject}".`);
        await loadMailbox(accessToken);
      },
    });
  };

  const requestBlockSender = (senderInput: string) => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    const cleaned = extractEmailAddress(senderInput) || senderInput.trim();
    if (!cleaned || !cleaned.includes('@')) {
      setError('Enter a valid sender email address to block.');
      return;
    }
    setPendingConfirmation({
      title: 'Create Gmail Block-Sender Filter?',
      description:
        'This will create a Gmail filter that automatically skips the Inbox and moves future emails from this sender to Trash.',
      details: [`Blocked Sender: ${cleaned}`, 'Action: Skip Inbox, Move to Trash'],
      confirmLabel: 'Create Block Filter',
      destructive: true,
      onConfirm: async () => {
        await createBlockSenderFilter(accessToken, cleaned);
        await recordAudit(
          'Create Gmail Block Filter',
          cleaned,
          'Success',
          `Created Gmail filter routing ${cleaned} to Trash.`
        );
        setNewBlockSender('');
        setNotice(`Created Gmail block filter for ${cleaned}.`);
        await loadMailbox(accessToken);
      },
    });
  };

  const requestSendOrDraft = (mode: 'send' | 'draft') => {
    if (!accessToken) {
      setNeedsAuth(true);
      return;
    }
    if (!composeTo.trim() || !composeTo.includes('@')) {
      setError('Enter a valid recipient email address in the To field.');
      return;
    }
    if (!composeSubject.trim()) {
      setError('Enter an email subject before continuing.');
      return;
    }
    if (!composeBody.trim()) {
      setError('Enter the email message body before continuing.');
      return;
    }
    setError(null);

    if (mode === 'send') {
      setPendingConfirmation({
        title: 'Send Email via Gmail?',
        description:
          'This will immediately send an email from your connected Gmail account on your behalf.',
        details: [
          `From: ${profile?.emailAddress || user?.email || 'Connected Gmail Account'}`,
          `To: ${composeTo.trim()}`,
          ...(composeCc.trim() ? [`Cc: ${composeCc.trim()}`] : []),
          `Subject: ${composeSubject.trim()}`,
        ],
        confirmLabel: 'Confirm & Send Email',
        onConfirm: async () => {
          await sendGmailMessage(accessToken, {
            to: composeTo.trim(),
            cc: composeCc.trim() || undefined,
            subject: composeSubject.trim(),
            body: composeBody,
          });
          await recordAudit(
            'Send Gmail Alert',
            composeTo.trim(),
            'Success',
            `Dispatched email "${composeSubject.trim()}" via Gmail API.`
          );
          setComposeTo('');
          setComposeCc('');
          setComposeSubject('');
          setComposeBody('');
          setNotice('Email sent via Gmail.');
        },
      });
    } else {
      setPendingConfirmation({
        title: 'Save Email as Gmail Draft?',
        description: 'This will create a new draft message in your Gmail Drafts folder.',
        details: [
          `To: ${composeTo.trim()}`,
          `Subject: ${composeSubject.trim()}`,
        ],
        confirmLabel: 'Confirm Save Draft',
        onConfirm: async () => {
          await createGmailDraft(accessToken, {
            to: composeTo.trim(),
            cc: composeCc.trim() || undefined,
            subject: composeSubject.trim(),
            body: composeBody,
          });
          await recordAudit(
            'Create Gmail Draft',
            composeTo.trim(),
            'Success',
            `Saved draft "${composeSubject.trim()}" to Gmail.`
          );
          setNotice('Draft saved to Gmail.');
        },
      });
    }
  };

  const prefillFromThreat = (threatId: string) => {
    const t = threats.find((item) => item.id === threatId);
    if (!t) return;
    setComposeSubject(`[XIPHOS ${t.severity.toUpperCase()} Alert] ${t.title}`);
    setComposeBody(
      `XIPHOS Security Operations Alert\n\n` +
        `Threat: ${t.title}\n` +
        `Severity: ${t.severity} | Category: ${t.category}\n` +
        `Source: ${t.sourceIp}\n` +
        `Target Asset: ${t.targetAsset}\n` +
        `Confidence: ${t.confidence}%\n` +
        `Detected At: ${t.timestamp}\n\n` +
        `Evidence Summary:\n${t.evidenceSummary}\n\n` +
        `Please review and coordinate containment within XIPHOS.`
    );
  };

  const prefillFromIncident = (incidentId: string) => {
    const inc = incidents.find((item) => item.id === incidentId);
    if (!inc) return;
    setComposeSubject(`[XIPHOS Incident ${inc.priority}] ${inc.title}`);
    setComposeBody(
      `XIPHOS Incident Response Dispatch\n\n` +
        `Incident ID: ${inc.id}\n` +
        `Title: ${inc.title}\n` +
        `Severity: ${inc.severity} | Priority: ${inc.priority} | Status: ${inc.status}\n` +
        `Assignee: ${inc.assignee}\n\n` +
        `Details:\n${inc.description}\n\n` +
        `Recommended Actions:\n${inc.recommendedActions.map((a, idx) => `${idx + 1}. ${a}`).join('\n')}`
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">
            Gmail Security &amp; Alert Dispatch
          </h1>
          <p className="text-xs text-[#5C5344] mt-1">
            Inspect real Gmail messages for phishing, spoofing, and risky attachments, or dispatch SOC alerts directly through your Google mailbox.
          </p>
        </div>

        {!needsAuth && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={loadingMailbox}
              onClick={() => void loadMailbox()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#1B1711] hover:border-[#996E00] transition-colors disabled:opacity-60 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingMailbox ? 'animate-spin' : ''}`} />
              Sync Inbox
            </button>
            <button
              type="button"
              onClick={handleDisconnectGmail}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white border border-[#D8CBA8] text-xs font-medium text-[#5C5344] hover:text-[#B91C1C] hover:border-red-200 transition-colors cursor-pointer"
            >
              Disconnect Gmail
            </button>
          </div>
        )}
      </div>

      {/* Alerts */}
      {error && (
        <div
          role="alert"
          className="p-3.5 rounded-xl bg-red-50 border border-red-200 text-xs text-red-800 flex items-start justify-between gap-3"
        >
          <div className="flex items-start gap-2">
            <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={() => setError(null)}
            aria-label="Dismiss error"
            className="text-red-700 hover:text-red-900 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {notice && (
        <div
          role="status"
          className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-start justify-between gap-3"
        >
          <div className="flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0 mt-0.5" />
            <span>{notice}</span>
          </div>
          <button
            type="button"
            onClick={() => setNotice(null)}
            aria-label="Dismiss notice"
            className="text-emerald-700 hover:text-emerald-900 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Unauthenticated Gate */}
      {needsAuth ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 p-6 sm:p-8 rounded-xl xiphos-surface flex flex-col justify-between gap-6">
            <div className="space-y-4">
              <div className="w-11 h-11 rounded-xl bg-[#EFE3BE] border border-[#F5B800]/50 flex items-center justify-center">
                <Mail className="w-5 h-5 text-[#785300]" />
              </div>
              <div>
                <h2 className="font-display text-xl font-bold text-[#1B1711]">
                  Connect Your Gmail Account
                </h2>
                <p className="text-sm text-[#57534E] mt-2 leading-relaxed max-w-prose">
                  Authorize Gmail access with Google Sign-In to scan your real inbox for phishing,
                  SPF/DKIM/DMARC authentication failures, and dangerous attachments, or send
                  incident dispatches directly from XIPHOS. Your access token stays strictly in
                  memory and clears automatically when you sign out.
                </p>
              </div>

              <div className="pt-2">
                <GoogleSignInButton
                  onClick={handleConnectGmail}
                  loading={connecting}
                  label="Sign in with Google"
                />
              </div>
            </div>

            <div className="pt-5 border-t border-[#ECE4CE] text-xs text-[#5C5344] flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#785300] shrink-0" />
              <span>
                Every email send, quarantine, filter creation, trash, or delete action requires explicit confirmation before execution.
              </span>
            </div>
          </div>

          <div className="lg:col-span-5 p-6 rounded-xl xiphos-surface space-y-4">
            <h3 className="font-display text-sm font-bold text-[#1B1711]">
              Enabled Gmail SOC Capabilities
            </h3>
            <ul className="space-y-3 text-xs text-[#57534E]">
              <li className="flex items-start gap-2.5 p-3 rounded-lg bg-[#FAF8F1] border border-[#E6DDBE]">
                <ShieldAlert className="w-4 h-4 text-[#785300] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">Real-Time Phishing &amp; BEC Inspection</p>
                  <p className="mt-0.5">
                    Evaluates SPF, DKIM, DMARC headers, Reply-To spoofing, punycode/IP URLs, and double-extension attachments.
                  </p>
                </div>
              </li>
              <li className="flex items-start gap-2.5 p-3 rounded-lg bg-[#FAF8F1] border border-[#E6DDBE]">
                <Send className="w-4 h-4 text-[#785300] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">SOC Alert Dispatch &amp; Drafts</p>
                  <p className="mt-0.5">
                    Compose security briefings pre-filled from XIPHOS threats or incidents and send or save drafts via Gmail.
                  </p>
                </div>
              </li>
              <li className="flex items-start gap-2.5 p-3 rounded-lg bg-[#FAF8F1] border border-[#E6DDBE]">
                <Tag className="w-4 h-4 text-[#785300] shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-[#1B1711]">Quarantine, Labels &amp; Sender Filters</p>
                  <p className="mt-0.5">
                    Quarantine suspicious emails under XIPHOS-Quarantine, move threats to Trash, or create Gmail block-sender filters.
                  </p>
                </div>
              </li>
            </ul>
          </div>
        </div>
      ) : (
        <>
          {/* Connected KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl xiphos-surface">
              <p className="text-xs text-[#5C5344]">Connected Mailbox</p>
              <p className="text-sm font-semibold text-[#1B1711] mt-1 truncate">
                {profile?.emailAddress || 'Loading...'}
              </p>
              <p className="text-[11px] font-mono text-[#785300] mt-1">
                {profile ? `${profile.messagesTotal.toLocaleString()} total messages` : 'Syncing profile'}
              </p>
            </div>
            <div className="p-4 rounded-xl xiphos-surface">
              <p className="text-xs text-[#5C5344]">Scanned in View</p>
              <p className="font-display text-2xl font-bold text-[#1B1711] mt-1">
                {messages.length}
              </p>
              <p className="text-[11px] text-[#6B604C] mt-0.5">Live Gmail messages analyzed</p>
            </div>
            <div className="p-4 rounded-xl xiphos-surface">
              <p className="text-xs text-[#5C5344]">Flagged Threats</p>
              <p className="font-display text-2xl font-bold text-[#B91C1C] mt-1">
                {flaggedCount}
              </p>
              <p className="text-[11px] text-[#6B604C] mt-0.5">
                {maliciousCount} malicious · {Math.max(0, flaggedCount - maliciousCount)} suspicious
              </p>
            </div>
            <div className="p-4 rounded-xl xiphos-surface">
              <p className="text-xs text-[#5C5344]">Labels &amp; Filters</p>
              <p className="font-display text-2xl font-bold text-[#1B1711] mt-1">
                {labels.length} / {filters.length}
              </p>
              <p className="text-[11px] text-[#6B604C] mt-0.5">Active Gmail labels / mail filters</p>
            </div>
          </div>

          {/* Module Tabs */}
          <div className="flex flex-wrap items-center gap-2 border-b border-[#DDD2B6] pb-3" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'inbox'}
              onClick={() => setActiveTab('inbox')}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'inbox'
                  ? 'bg-[#8C6200] text-[#FAF8F1]'
                  : 'bg-white border border-[#E5DAC0] text-[#57534E] hover:bg-[#F3EBD3]'
              }`}
            >
              <Inbox className="w-3.5 h-3.5" />
              Inbox Threat Scanner
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'compose'}
              onClick={() => setActiveTab('compose')}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'compose'
                  ? 'bg-[#8C6200] text-[#FAF8F1]'
                  : 'bg-white border border-[#E5DAC0] text-[#57534E] hover:bg-[#F3EBD3]'
              }`}
            >
              <Send className="w-3.5 h-3.5" />
              Compose &amp; Send Alert
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'filters'}
              onClick={() => setActiveTab('filters')}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'filters'
                  ? 'bg-[#8C6200] text-[#FAF8F1]'
                  : 'bg-white border border-[#E5DAC0] text-[#57534E] hover:bg-[#F3EBD3]'
              }`}
            >
              <Filter className="w-3.5 h-3.5" />
              Labels &amp; Block Filters
            </button>
          </div>

          {/* TAB 1: INBOX THREAT SCANNER */}
          {activeTab === 'inbox' && (
            <div className="space-y-4">
              {/* Search & Label Filter Bar */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void loadMailbox();
                }}
                className="p-4 rounded-xl xiphos-surface flex flex-wrap items-center gap-3"
              >
                <div className="relative flex-1 min-w-[220px]">
                  <Search className="w-4 h-4 text-[#8A7F6E] absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Gmail query (e.g. has:attachment, is:unread, from:billing)..."
                    aria-label="Search Gmail messages"
                    className="w-full pl-9 pr-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                  />
                </div>
                <label htmlFor="gmail-label-filter" className="sr-only">
                  Filter by Gmail label
                </label>
                <select
                  id="gmail-label-filter"
                  value={selectedLabelId}
                  onChange={(e) => {
                    const nextLabel = e.target.value;
                    setSelectedLabelId(nextLabel);
                    void loadMailbox(accessToken ?? undefined, searchQuery, nextLabel);
                  }}
                  className="bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] focus:outline-none focus:border-[#996E00]"
                >
                  <option value="INBOX">INBOX</option>
                  <option value="ALL">All Mail</option>
                  <option value="SPAM">SPAM</option>
                  <option value="SENT">SENT</option>
                  <option value="TRASH">TRASH</option>
                  {labels
                    .filter((l) => l.type === 'user')
                    .map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.name}
                      </option>
                    ))}
                </select>
                <button
                  type="submit"
                  disabled={loadingMailbox}
                  className="px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] transition-colors disabled:opacity-60 cursor-pointer"
                >
                  {loadingMailbox ? 'Scanning...' : 'Scan Messages'}
                </button>
              </form>

              {/* Split Inbox + Deep Inspector */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                {/* Message List */}
                <div className="lg:col-span-5 rounded-xl xiphos-surface overflow-hidden flex flex-col">
                  <div className="px-4 py-3 border-b border-[#E6DDBE] flex items-center justify-between">
                    <h2 className="text-xs font-semibold text-[#1B1711]">
                      Messages ({analyzedMessages.length})
                    </h2>
                    <span className="text-[11px] text-[#6B604C]">Select to inspect headers</span>
                  </div>

                  {loadingMailbox ? (
                    <div className="p-8 text-center text-xs text-[#5C5344]">
                      Fetching and analyzing Gmail messages...
                    </div>
                  ) : analyzedMessages.length === 0 ? (
                    <div className="p-8 text-center space-y-2">
                      <p className="text-sm font-semibold text-[#1B1711]">No messages matched</p>
                      <p className="text-xs text-[#5C5344]">
                        Try clearing your search query or switching to All Mail.
                      </p>
                    </div>
                  ) : (
                    <div className="divide-y divide-[#EFE8D5] max-h-[620px] overflow-y-auto">
                      {analyzedMessages.map(({ message, analysis }) => {
                        const selected = message.id === selectedMessageId;
                        return (
                          <button
                            key={message.id}
                            type="button"
                            onClick={() => setSelectedMessageId(message.id)}
                            className={`w-full text-left p-3.5 transition-colors cursor-pointer ${
                              selected ? 'bg-[#FEF6D8]' : 'hover:bg-[#FAF8F1]'
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <p
                                className={`text-xs truncate ${
                                  message.unread
                                    ? 'font-bold text-[#1B1711]'
                                    : 'font-medium text-[#3F382E]'
                                }`}
                              >
                                {message.subject}
                              </p>
                              <span
                                className={`shrink-0 px-2 py-0.5 rounded border text-[10px] font-semibold ${verdictStyle(
                                  analysis.verdict
                                )}`}
                              >
                                {analysis.verdict} · {analysis.riskScore}
                              </span>
                            </div>
                            <p className="text-[11px] text-[#5C5344] truncate mt-1">{message.from}</p>
                            <div className="flex items-center justify-between gap-2 mt-1.5 text-[10px] text-[#6B604C]">
                              <span className="truncate">{message.snippet}</span>
                              {message.attachments.length > 0 && (
                                <span className="inline-flex items-center gap-0.5 shrink-0 font-mono text-[#785300]">
                                  <Paperclip className="w-3 h-3" />
                                  {message.attachments.length}
                                </span>
                              )}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Deep Inspector */}
                <div className="lg:col-span-7 rounded-xl xiphos-surface p-5 space-y-5">
                  {!selectedEntry ? (
                    <div className="py-16 text-center space-y-2">
                      <MailOpen className="w-8 h-8 text-[#D99B00] mx-auto" />
                      <p className="text-sm font-semibold text-[#1B1711]">
                        Select a Gmail message to inspect
                      </p>
                      <p className="text-xs text-[#5C5344]">
                        View SPF/DKIM/DMARC verification, extracted URLs, attachment risk, and SOC actions.
                      </p>
                    </div>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E6DDBE] pb-4">
                        <div className="min-w-0 flex-1">
                          <h2 className="font-display text-lg font-bold text-[#1B1711] break-words">
                            {selectedEntry.message.subject}
                          </h2>
                          <div className="mt-2 space-y-1 text-xs text-[#57534E]">
                            <p>
                              <span className="font-semibold text-[#1B1711]">From:</span>{' '}
                              {selectedEntry.message.from}
                            </p>
                            {selectedEntry.message.replyTo && (
                              <p>
                                <span className="font-semibold text-[#1B1711]">Reply-To:</span>{' '}
                                {selectedEntry.message.replyTo}
                              </p>
                            )}
                            <p>
                              <span className="font-semibold text-[#1B1711]">Date:</span>{' '}
                              {selectedEntry.message.date || selectedEntry.message.internalDate}
                            </p>
                          </div>
                        </div>
                        <div className="text-right shrink-0">
                          <span
                            className={`inline-block px-2.5 py-1 rounded-lg border text-xs font-bold ${verdictStyle(
                              selectedEntry.analysis.verdict
                            )}`}
                          >
                            {selectedEntry.analysis.verdict} ({selectedEntry.analysis.riskScore}/100)
                          </span>
                          <div className="flex items-center justify-end gap-1.5 mt-2">
                            <span
                              className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${authBadgeStyle(
                                selectedEntry.analysis.spfStatus
                              )}`}
                            >
                              SPF: {selectedEntry.analysis.spfStatus}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${authBadgeStyle(
                                selectedEntry.analysis.dkimStatus
                              )}`}
                            >
                              DKIM: {selectedEntry.analysis.dkimStatus}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${authBadgeStyle(
                                selectedEntry.analysis.dmarcStatus
                              )}`}
                            >
                              DMARC: {selectedEntry.analysis.dmarcStatus}
                            </span>
                          </div>
                        </div>
                      </div>

                      {/* SOC & Mailbox Actions */}
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() =>
                            void handleEscalateEmailToThreat(
                              selectedEntry.message,
                              selectedEntry.analysis
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Escalate to Threat Feed
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() =>
                            void handleCreateIncidentFromEmail(
                              selectedEntry.message,
                              selectedEntry.analysis
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#FEF6D8] border border-[#B8860B] text-[#634300] text-xs font-semibold hover:bg-[#FDE9A2] transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          Open Incident
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => requestQuarantineEmail(selectedEntry.message)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-[#D8CBA8] text-[#1B1711] text-xs font-medium hover:border-[#996E00] transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          <Tag className="w-3.5 h-3.5 text-[#785300]" />
                          Quarantine
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => requestToggleReadState(selectedEntry.message)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-[#D8CBA8] text-[#1B1711] text-xs font-medium hover:border-[#996E00] transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          <MailOpen className="w-3.5 h-3.5 text-[#5C5344]" />
                          {selectedEntry.message.unread ? 'Mark Read' : 'Mark Unread'}
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => requestBlockSender(selectedEntry.message.from)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-[#D8CBA8] text-[#B45309] text-xs font-medium hover:border-amber-300 transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          Block Sender
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => requestTrashEmail(selectedEntry.message)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-red-200 text-[#B91C1C] text-xs font-medium hover:bg-red-50 transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Move to Trash
                        </button>
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => requestPermanentDeleteEmail(selectedEntry.message)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 text-white text-xs font-semibold hover:bg-red-700 transition-colors disabled:opacity-60 cursor-pointer"
                        >
                          Delete Permanently
                        </button>
                      </div>

                      {/* Detected Security Indicators */}
                      <div className="space-y-2">
                        <h3 className="text-xs font-semibold text-[#1B1711]">
                          Security Indicators ({selectedEntry.analysis.indicators.length})
                        </h3>
                        {selectedEntry.analysis.indicators.length === 0 ? (
                          <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
                            <ShieldCheck className="w-4 h-4 text-[#15803D] shrink-0" />
                            <span>No spoofing, credential lure, or dangerous attachment indicators detected.</span>
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {selectedEntry.analysis.indicators.map((ind, idx) => (
                              <div
                                key={idx}
                                className="p-3 rounded-lg bg-[#FAF8F1] border border-[#E5DAC0] text-xs flex items-start gap-2.5"
                              >
                                <AlertTriangle className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" />
                                <div>
                                  <p className="font-semibold text-[#1B1711]">
                                    {ind.label}{' '}
                                    <span className="font-mono text-[10px] text-[#785300]">
                                      [{ind.severity}]
                                    </span>
                                  </p>
                                  <p className="text-[#57534E] mt-0.5">{ind.detail}</p>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Attachments & Extracted URLs */}
                      {(selectedEntry.message.attachments.length > 0 ||
                        selectedEntry.analysis.extractedUrls.length > 0) && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                          {selectedEntry.message.attachments.length > 0 && (
                            <div className="p-3.5 rounded-lg bg-[#FAF8F1] border border-[#E5DAC0] space-y-2">
                              <p className="text-xs font-semibold text-[#1B1711] flex items-center gap-1.5">
                                <FileWarning className="w-3.5 h-3.5 text-[#785300]" />
                                Attachments ({selectedEntry.message.attachments.length})
                              </p>
                              <ul className="space-y-1.5 text-[11px] font-mono text-[#3F382E]">
                                {selectedEntry.message.attachments.map((att, idx) => (
                                  <li key={idx} className="truncate">
                                    {att.filename} ({Math.max(1, Math.round(att.size / 1024))} KB)
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {selectedEntry.analysis.extractedUrls.length > 0 && (
                            <div className="p-3.5 rounded-lg bg-[#FAF8F1] border border-[#E5DAC0] space-y-2">
                              <div className="flex items-center justify-between gap-2">
                                <p className="text-xs font-semibold text-[#1B1711] flex items-center gap-1.5">
                                  <Link2 className="w-3.5 h-3.5 text-[#785300]" />
                                  Extracted URLs ({selectedEntry.analysis.extractedUrls.length})
                                </p>
                                <button
                                  type="button"
                                  onClick={() => setActiveNav('phishing')}
                                  className="text-[11px] font-medium text-[#785300] hover:underline cursor-pointer"
                                >
                                  Open Phishing Module →
                                </button>
                              </div>
                              <ul className="space-y-1 text-[11px] font-mono text-[#3F382E] max-h-28 overflow-y-auto">
                                {selectedEntry.analysis.extractedUrls.map((url, idx) => (
                                  <li key={idx} className="truncate">
                                    {url}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}

                      {/* Message Body */}
                      <div className="space-y-1.5">
                        <h3 className="text-xs font-semibold text-[#1B1711]">Message Content</h3>
                        <pre className="p-3.5 rounded-lg bg-[#FAF8F1] border border-[#E5DAC0] text-xs text-[#3F382E] whitespace-pre-wrap break-words font-sans max-h-60 overflow-y-auto">
                          {selectedEntry.message.bodyText || selectedEntry.message.snippet || '(Empty message body)'}
                        </pre>
                      </div>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: COMPOSE & SEND ALERT */}
          {activeTab === 'compose' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-8 p-6 rounded-xl xiphos-surface space-y-4">
                <div>
                  <h2 className="font-display text-lg font-bold text-[#1B1711]">
                    Send Security Alert or Incident Briefing
                  </h2>
                  <p className="text-xs text-[#5C5344] mt-1">
                    Dispatch an email or save a draft directly via your connected Gmail account ({profile?.emailAddress}).
                  </p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label htmlFor="gmail-compose-to" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                      Recipient (To)
                    </label>
                    <input
                      id="gmail-compose-to"
                      type="email"
                      value={composeTo}
                      onChange={(e) => setComposeTo(e.target.value)}
                      placeholder="security-team@organization.com"
                      className="w-full px-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                    />
                  </div>
                  <div>
                    <label htmlFor="gmail-compose-cc" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                      Cc (Optional)
                    </label>
                    <input
                      id="gmail-compose-cc"
                      type="text"
                      value={composeCc}
                      onChange={(e) => setComposeCc(e.target.value)}
                      placeholder="ciso@organization.com"
                      className="w-full px-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="gmail-compose-subject" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                    Subject
                  </label>
                  <input
                    id="gmail-compose-subject"
                    type="text"
                    value={composeSubject}
                    onChange={(e) => setComposeSubject(e.target.value)}
                    placeholder="[XIPHOS Alert] Action required..."
                    className="w-full px-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                  />
                </div>

                <div>
                  <label htmlFor="gmail-compose-body" className="block text-xs font-medium text-[#3F382E] mb-1.5">
                    Message Body
                  </label>
                  <textarea
                    id="gmail-compose-body"
                    rows={8}
                    value={composeBody}
                    onChange={(e) => setComposeBody(e.target.value)}
                    placeholder="Write your security alert, mitigation guidance, or executive summary..."
                    className="w-full px-3 py-2.5 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={() => requestSendOrDraft('send')}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] transition-colors disabled:opacity-60 cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    Send via Gmail
                  </button>
                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={() => requestSendOrDraft('draft')}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-white border border-[#D8CBA8] text-[#1B1711] text-xs font-semibold hover:bg-[#FAF8F1] hover:border-[#996E00] transition-colors disabled:opacity-60 cursor-pointer"
                  >
                    Save as Draft
                  </button>
                </div>
              </div>

              {/* Pre-fill from Active SOC Telemetry */}
              <div className="lg:col-span-4 p-6 rounded-xl xiphos-surface space-y-4">
                <h3 className="font-display text-sm font-bold text-[#1B1711]">
                  Pre-Fill from Workspace
                </h3>
                <p className="text-xs text-[#5C5344]">
                  Select an active XIPHOS threat or incident to populate a structured security alert email.
                </p>

                <div className="space-y-2">
                  <label htmlFor="prefill-threat" className="block text-xs font-medium text-[#3F382E]">
                    Active Threats ({threats.length})
                  </label>
                  <select
                    id="prefill-threat"
                    defaultValue=""
                    onChange={(e) => {
                      if (e.target.value) prefillFromThreat(e.target.value);
                    }}
                    disabled={threats.length === 0}
                    className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] disabled:opacity-60"
                  >
                    <option value="">
                      {threats.length === 0 ? 'No threats in workspace yet' : 'Select threat to load...'}
                    </option>
                    {threats.map((t) => (
                      <option key={t.id} value={t.id}>
                        [{t.severity}] {t.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-2">
                  <label htmlFor="prefill-incident" className="block text-xs font-medium text-[#3F382E]">
                    Active Incidents ({incidents.length})
                  </label>
                  <select
                    id="prefill-incident"
                    defaultValue=""
                    onChange={(e) => {
                      if (e.target.value) prefillFromIncident(e.target.value);
                    }}
                    disabled={incidents.length === 0}
                    className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-xs text-[#1B1711] disabled:opacity-60"
                  >
                    <option value="">
                      {incidents.length === 0 ? 'No incidents in workspace yet' : 'Select incident to load...'}
                    </option>
                    {incidents.map((inc) => (
                      <option key={inc.id} value={inc.id}>
                        [{inc.priority}] {inc.title}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: LABELS & BLOCK FILTERS */}
          {activeTab === 'filters' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-6 p-6 rounded-xl xiphos-surface space-y-4">
                <div>
                  <h2 className="font-display text-base font-bold text-[#1B1711]">
                    Block-Sender Gmail Filters ({filters.length})
                  </h2>
                  <p className="text-xs text-[#5C5344] mt-1">
                    Automatically route malicious senders straight to Trash using native Gmail settings filters.
                  </p>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    requestBlockSender(newBlockSender);
                  }}
                  className="flex flex-wrap gap-2"
                >
                  <input
                    type="email"
                    value={newBlockSender}
                    onChange={(e) => setNewBlockSender(e.target.value)}
                    placeholder="malicious-sender@domain.tld"
                    aria-label="Sender email to block"
                    className="flex-1 min-w-[200px] px-3 py-2 bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#8A7F6E] focus:outline-none focus:border-[#996E00]"
                  />
                  <button
                    type="submit"
                    disabled={actionBusy}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] transition-colors cursor-pointer"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    Block Sender
                  </button>
                </form>

                {filters.length === 0 ? (
                  <p className="text-xs text-[#6B604C] py-6 text-center bg-[#FAF8F1] rounded-lg border border-[#E6DDBE]">
                    No Gmail filters configured in this account.
                  </p>
                ) : (
                  <div className="divide-y divide-[#EFE8D5] border border-[#E6DDBE] rounded-lg overflow-hidden">
                    {filters.map((f) => (
                      <div key={f.id} className="p-3 bg-white text-xs space-y-1">
                        <p className="font-semibold text-[#1B1711]">
                          {f.criteria?.from
                            ? `From: ${f.criteria.from}`
                            : f.criteria?.query
                              ? `Query: ${f.criteria.query}`
                              : `Filter ${f.id}`}
                        </p>
                        <p className="text-[11px] text-[#5C5344] font-mono">
                          Add: {f.action?.addLabelIds?.join(', ') || 'None'} · Remove:{' '}
                          {f.action?.removeLabelIds?.join(', ') || 'None'}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="lg:col-span-6 p-6 rounded-xl xiphos-surface space-y-4">
                <div>
                  <h2 className="font-display text-base font-bold text-[#1B1711]">
                    Mailbox Labels ({labels.length})
                  </h2>
                  <p className="text-xs text-[#5C5344] mt-1">
                    System and custom labels synced from your Gmail account.
                  </p>
                </div>

                {labels.length === 0 ? (
                  <p className="text-xs text-[#6B604C] py-6 text-center bg-[#FAF8F1] rounded-lg border border-[#E6DDBE]">
                    No labels loaded yet.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-2 max-h-80 overflow-y-auto">
                    {labels.map((lbl) => (
                      <span
                        key={lbl.id}
                        className={`px-2.5 py-1 rounded-lg border text-xs font-medium ${
                          lbl.name === 'XIPHOS-Quarantine'
                            ? 'bg-[#EFE3BE] border-[#B8860B] text-[#634300]'
                            : 'bg-[#FAF8F1] border-[#E5DAC0] text-[#3F382E]'
                        }`}
                      >
                        {lbl.name}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {/* Mandatory Explicit Confirmation Modal for All Mutating / Destructive Gmail Actions */}
      {pendingConfirmation && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#1B1610]/50 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="gmail-confirm-title"
        >
          <div className="w-full max-w-md rounded-xl bg-white border border-[#D8CBA8] shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div
                  className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                    pendingConfirmation.destructive
                      ? 'bg-red-50 text-[#B91C1C]'
                      : 'bg-[#EFE3BE] text-[#785300]'
                  }`}
                >
                  <AlertTriangle className="w-4 h-4" />
                </div>
                <h2 id="gmail-confirm-title" className="font-display text-base font-bold text-[#1B1711]">
                  {pendingConfirmation.title}
                </h2>
              </div>
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => setPendingConfirmation(null)}
                aria-label="Close confirmation dialog"
                className="p-1 text-[#5C5344] hover:text-[#1B1711] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-[#57534E] leading-relaxed">
              {pendingConfirmation.description}
            </p>

            <div className="p-3 rounded-lg bg-[#FAF8F1] border border-[#E5DAC0] space-y-1 text-xs text-[#3F382E]">
              {pendingConfirmation.details.map((line, idx) => (
                <p key={idx} className="break-words">
                  {line}
                </p>
              ))}
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => setPendingConfirmation(null)}
                className="px-4 py-2 rounded-lg bg-white border border-[#D8CBA8] text-xs font-semibold text-[#57534E] hover:bg-[#FAF8F1] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => void executeConfirmedAction()}
                className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors disabled:opacity-60 cursor-pointer ${
                  pendingConfirmation.destructive
                    ? 'bg-[#B91C1C] text-white hover:bg-[#B91C1C]'
                    : 'bg-[#8C6200] text-[#FAF8F1] hover:bg-[#704E00]'
                }`}
              >
                {actionBusy ? 'Processing...' : pendingConfirmation.confirmLabel}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
