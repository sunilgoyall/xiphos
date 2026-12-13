import {
  encodeMimeEmail,
  extractAttachments,
  extractBodyText,
  extractHeader,
  type GmailMessagePayload,
  type ParsedGmailMessage,
} from '../engine/gmailThreatAnalyzer';

const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';

export class GmailAuthExpiredError extends Error {
  constructor(message = 'Your Gmail session expired or lacks required permissions. Please sign in with Google again.') {
    super(message);
    this.name = 'GmailAuthExpiredError';
  }
}

export interface GmailProfile {
  emailAddress: string;
  messagesTotal: number;
  threadsTotal: number;
  historyId?: string;
}

export interface GmailLabel {
  id: string;
  name: string;
  type?: 'system' | 'user';
  messagesTotal?: number;
  messagesUnread?: number;
}

export interface GmailFilter {
  id: string;
  criteria?: {
    from?: string;
    to?: string;
    subject?: string;
    query?: string;
  };
  action?: {
    addLabelIds?: string[];
    removeLabelIds?: string[];
    forward?: string;
  };
}

interface RawGmailMessage {
  id: string;
  threadId: string;
  labelIds?: string[];
  snippet?: string;
  internalDate?: string;
  payload?: GmailMessagePayload;
}

async function gmailFetch<T>(
  accessToken: string,
  path: string,
  init?: RequestInit
): Promise<T> {
  const response = await fetch(`${GMAIL_API_BASE}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (response.status === 401) {
    throw new GmailAuthExpiredError();
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const apiMessage =
      (data as { error?: { message?: string } } | null)?.error?.message ||
      `Gmail API request failed (${response.status})`;
    if (response.status === 403 && /insufficient/i.test(apiMessage)) {
      throw new GmailAuthExpiredError(
        'Insufficient Gmail permissions granted. Click Sign in with Google to authorize the requested Gmail scopes.'
      );
    }
    throw new Error(apiMessage);
  }

  return data as T;
}

function parseRawGmailMessage(raw: RawGmailMessage): ParsedGmailMessage {
  const headers = raw.payload?.headers ?? [];
  const labelIds = raw.labelIds ?? [];
  return {
    id: raw.id,
    threadId: raw.threadId,
    labelIds,
    snippet: raw.snippet ?? '',
    internalDate: raw.internalDate
      ? new Date(Number(raw.internalDate)).toISOString()
      : new Date().toISOString(),
    subject: extractHeader(headers, 'Subject') || '(No Subject)',
    from: extractHeader(headers, 'From') || 'Unknown Sender',
    to: extractHeader(headers, 'To'),
    replyTo: extractHeader(headers, 'Reply-To'),
    returnPath: extractHeader(headers, 'Return-Path'),
    date: extractHeader(headers, 'Date'),
    authenticationResults: extractHeader(headers, 'Authentication-Results'),
    bodyText: extractBodyText(raw.payload),
    attachments: extractAttachments(raw.payload),
    unread: labelIds.includes('UNREAD'),
  };
}

export async function getGmailProfile(accessToken: string): Promise<GmailProfile> {
  return gmailFetch<GmailProfile>(accessToken, '/profile');
}

export async function listGmailLabels(accessToken: string): Promise<GmailLabel[]> {
  const data = await gmailFetch<{ labels?: GmailLabel[] }>(accessToken, '/labels');
  return data.labels ?? [];
}

export async function listGmailMessages(
  accessToken: string,
  options: { q?: string; labelIds?: string[]; maxResults?: number } = {}
): Promise<ParsedGmailMessage[]> {
  const params = new URLSearchParams();
  params.set('maxResults', String(options.maxResults ?? 15));
  if (options.q?.trim()) params.set('q', options.q.trim());
  if (options.labelIds?.length) {
    for (const labelId of options.labelIds) {
      params.append('labelIds', labelId);
    }
  }

  const list = await gmailFetch<{ messages?: Array<{ id: string; threadId: string }> }>(
    accessToken,
    `/messages?${params.toString()}`
  );

  const refs = list.messages ?? [];
  if (refs.length === 0) return [];

  const detailed = await Promise.all(
    refs.map((ref) =>
      gmailFetch<RawGmailMessage>(accessToken, `/messages/${encodeURIComponent(ref.id)}?format=full`)
    )
  );

  return detailed.map(parseRawGmailMessage);
}

export async function sendGmailMessage(
  accessToken: string,
  params: { to: string; subject: string; body: string; cc?: string }
): Promise<{ id: string; threadId: string }> {
  const raw = encodeMimeEmail(params);
  return gmailFetch<{ id: string; threadId: string }>(accessToken, '/messages/send', {
    method: 'POST',
    body: JSON.stringify({ raw }),
  });
}

export async function createGmailDraft(
  accessToken: string,
  params: { to: string; subject: string; body: string; cc?: string }
): Promise<{ id: string }> {
  const raw = encodeMimeEmail(params);
  return gmailFetch<{ id: string }>(accessToken, '/drafts', {
    method: 'POST',
    body: JSON.stringify({ message: { raw } }),
  });
}

export async function ensureQuarantineLabel(accessToken: string): Promise<GmailLabel> {
  const labels = await listGmailLabels(accessToken);
  const existing = labels.find((l) => l.name === 'XIPHOS-Quarantine');
  if (existing) return existing;

  return gmailFetch<GmailLabel>(accessToken, '/labels', {
    method: 'POST',
    body: JSON.stringify({
      name: 'XIPHOS-Quarantine',
      labelListVisibility: 'labelShow',
      messageListVisibility: 'show',
    }),
  });
}

export async function modifyGmailMessageLabels(
  accessToken: string,
  messageId: string,
  mod: { addLabelIds?: string[]; removeLabelIds?: string[] }
): Promise<RawGmailMessage> {
  return gmailFetch<RawGmailMessage>(
    accessToken,
    `/messages/${encodeURIComponent(messageId)}/modify`,
    {
      method: 'POST',
      body: JSON.stringify(mod),
    }
  );
}

export async function trashGmailMessage(accessToken: string, messageId: string): Promise<void> {
  await gmailFetch(accessToken, `/messages/${encodeURIComponent(messageId)}/trash`, {
    method: 'POST',
  });
}

export async function deleteGmailMessagePermanently(
  accessToken: string,
  messageId: string
): Promise<void> {
  await gmailFetch(accessToken, `/messages/${encodeURIComponent(messageId)}`, {
    method: 'DELETE',
  });
}

export async function listGmailFilters(accessToken: string): Promise<GmailFilter[]> {
  const data = await gmailFetch<{ filter?: GmailFilter[] }>(accessToken, '/settings/filters');
  return data.filter ?? [];
}

export async function createBlockSenderFilter(
  accessToken: string,
  senderEmail: string
): Promise<GmailFilter> {
  return gmailFetch<GmailFilter>(accessToken, '/settings/filters', {
    method: 'POST',
    body: JSON.stringify({
      criteria: { from: senderEmail },
      action: { addLabelIds: ['TRASH'], removeLabelIds: ['INBOX'] },
    }),
  });
}
