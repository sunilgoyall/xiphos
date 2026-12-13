import 'dotenv/config';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { WebSocket, WebSocketServer } from 'ws';
import { GoogleGenAI, Type } from '@google/genai';
import { z } from 'zod';
import {
  analyzeFileStatic,
  analyzePhishingUrl,
  analyzeSecurityLogs,
  isPrivateOrRestrictedHost,
  parseAndAnalyzeNetworkFlows,
} from './src/engine/analyzers.ts';
import {
  evaluateMLModel,
  generateBenchmarkDataset,
  parseFeatureDataset,
} from './src/engine/mlEngine.ts';
import {
  buildProviderWebhookPayload,
  maskWebhookSecret,
  validateWebhookTarget,
} from './src/engine/webhookEngine.ts';
import {
  ALLOWED_BROADCAST_TYPES,
  isAllowedRequestOrigin,
  sanitizeExternalUrl,
  sanitizeFileName,
  validateIndicator,
} from './src/engine/securityGuards.ts';
import type { IntegrationStatus, VulnerabilityRecord, WebhookDeliveryLog } from './src/types/xiphos.ts';

const PORT = 3000;
const isProd = process.env.NODE_ENV === 'production';

function isConfiguredSecret(val?: string): boolean {
  const trimmed = (val ?? '').trim();
  return (
    trimmed.length > 0 &&
    !trimmed.startsWith('MY_') &&
    !trimmed.startsWith('YOUR_') &&
    trimmed !== '""'
  );
}

// ---------------- GEMINI SERVER-SIDE CLIENT ----------------
function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!isConfiguredSecret(apiKey)) return null;
  return new GoogleGenAI({
    apiKey: apiKey!.trim(),
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

// ---------------- BOUNDED RATE LIMITER ----------------
const MAX_RATE_STORE_ENTRIES = 10_000;
const rateStore = new Map<string, { count: number; resetAt: number }>();

function pruneRateStore(now: number) {
  for (const [k, v] of rateStore) {
    if (now > v.resetAt) rateStore.delete(k);
  }
  if (rateStore.size > MAX_RATE_STORE_ENTRIES) {
    const excess = rateStore.size - MAX_RATE_STORE_ENTRIES;
    let removed = 0;
    for (const k of rateStore.keys()) {
      rateStore.delete(k);
      if (++removed >= excess) break;
    }
  }
}

function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const key = `${req.ip || 'unknown'}:${req.baseUrl || req.path}`;
    const now = Date.now();
    if (rateStore.size > MAX_RATE_STORE_ENTRIES / 2) {
      pruneRateStore(now);
    }
    const record = rateStore.get(key);
    if (!record || now > record.resetAt) {
      rateStore.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (record.count >= maxRequests) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please retry shortly.' });
    }
    record.count++;
    return next();
  };
}

// ---------------- CISA KEV IN-MEMORY CACHE ----------------
let kevCache: { fetchedAt: string; vulnerabilities: VulnerabilityRecord[] } | null = null;
let kevCacheExpiry = 0;

async function fetchCisaKev(): Promise<{ fetchedAt: string; vulnerabilities: VulnerabilityRecord[] }> {
  if (kevCache && Date.now() < kevCacheExpiry) {
    return kevCache;
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: controller.signal, headers: { 'User-Agent': 'XIPHOS-SOC/1.0' } }
    );
    if (!resp.ok) throw new Error(`CISA KEV HTTP ${resp.status}`);
    const data = (await resp.json()) as {
      dateReleased?: string;
      vulnerabilities?: Array<{
        cveID: string;
        vendorProject: string;
        product: string;
        vulnerabilityName: string;
        dateAdded: string;
        shortDescription: string;
        requiredAction: string;
      }>;
    };
    const list = (data.vulnerabilities ?? []).slice(0, 25).map((item, idx): VulnerabilityRecord => ({
      id: `KEV-${item.cveID}-${idx}`,
      cveId: item.cveID,
      description: `${item.vulnerabilityName}: ${item.shortDescription}`,
      severity: 'Critical',
      cvssScore: 9.0,
      affectedSoftware: `${item.vendorProject} ${item.product}`,
      publishedDate: item.dateAdded,
      kevListed: true,
      remediation: item.requiredAction,
      references: [`https://nvd.nist.gov/vuln/detail/${item.cveID}`],
      source: 'CISA KEV Catalog',
      dataState: 'LIVE',
    }));
    kevCache = { fetchedAt: new Date().toISOString(), vulnerabilities: list };
    kevCacheExpiry = Date.now() + 30 * 60 * 1000;
    return kevCache;
  } finally {
    clearTimeout(timeout);
  }
}

// ---------------- UPLOAD CONFIG (MEMORY ONLY, NEVER EXECUTED) ----------------
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024, files: 1 }, // 15 MB max
});

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers compatible with iframe preview & Firebase Google Auth popups
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (isProd) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  // Same-origin CSRF protection for mutating API routes
  app.use('/api', (req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const origin = req.headers.origin;
      const host = req.headers.host;
      const forwardedHost = typeof req.headers['x-forwarded-host'] === 'string'
        ? req.headers['x-forwarded-host']
        : undefined;
      if (!isAllowedRequestOrigin(origin, host, forwardedHost, process.env.APP_URL)) {
        return res.status(403).json({ error: 'Cross-origin request rejected by XIPHOS security policy.' });
      }
    }
    next();
  });

  app.use(express.json({ limit: '4mb' }));
  app.use('/api', rateLimit(140, 60_000));

  const server = http.createServer(app);

  // ---------------- HARDENED WEBSOCKET SERVER ----------------
  const MAX_WS_CLIENTS = 200;
  const wss = new WebSocketServer({
    server,
    path: '/ws',
    maxPayload: 64 * 1024, // 64 KB max frame size
    verifyClient: (info, done) => {
      const origin = info.origin;
      const host = info.req.headers.host;
      const forwardedHost = typeof info.req.headers['x-forwarded-host'] === 'string'
        ? info.req.headers['x-forwarded-host']
        : undefined;
      if (!isAllowedRequestOrigin(origin, host, forwardedHost, process.env.APP_URL)) {
        done(false, 403, 'Origin not allowed');
        return;
      }
      if (wsClients.size >= MAX_WS_CLIENTS) {
        done(false, 503, 'Too many WebSocket connections');
        return;
      }
      done(true);
    },
  });
  const wsClients = new Set<WebSocket>();

  const wsIncomingSchema = z.object({
    type: z.enum(['ping', ...ALLOWED_BROADCAST_TYPES]),
    payload: z.record(z.string(), z.unknown()).optional(),
  });

  function broadcastEvent(type: string, payload: unknown) {
    const message = JSON.stringify({
      type,
      payload,
      timestamp: new Date().toISOString(),
    });
    if (message.length > 64 * 1024) return;
    for (const client of wsClients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(message);
      }
    }
  }

  wss.on('connection', (socket) => {
    wsClients.add(socket);
    socket.send(
      JSON.stringify({
        type: 'connection:ready',
        payload: { connectedClients: wsClients.size, mode: 'LIVE_WS' },
        timestamp: new Date().toISOString(),
      })
    );

    socket.on('message', (raw) => {
      try {
        const text = raw.toString();
        if (text.length > 32 * 1024) return;
        const parsed = wsIncomingSchema.safeParse(JSON.parse(text));
        if (!parsed.success) return;
        if (parsed.data.type === 'ping') {
          socket.send(JSON.stringify({ type: 'pong', timestamp: new Date().toISOString() }));
        } else if (parsed.data.payload) {
          broadcastEvent(parsed.data.type, parsed.data.payload);
        }
      } catch {
        // ignore invalid WS frames
      }
    });

    socket.on('close', () => {
      wsClients.delete(socket);
    });
  });

  // ---------------- API ROUTES ----------------
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'operational',
      wsClients: wsClients.size,
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/integrations/status', (_req, res) => {
    const hasGemini = isConfiguredSecret(process.env.GEMINI_API_KEY);
    const hasVT = isConfiguredSecret(process.env.VIRUSTOTAL_API_KEY);
    const hasOtx = isConfiguredSecret(process.env.OTX_API_KEY);
    const hasAbuse = isConfiguredSecret(process.env.ABUSEIPDB_API_KEY);
    const hasNvdKey = isConfiguredSecret(process.env.NVD_API_KEY);
    const hasSmtp = isConfiguredSecret(process.env.SMTP_HOST) && isConfiguredSecret(process.env.SMTP_USER);
    const hasSlackWebhook = isConfiguredSecret(process.env.SLACK_WEBHOOK_URL);

    const integrations: IntegrationStatus[] = [
      {
        id: 'gemini',
        name: 'Gemini AI Analysis Engine',
        category: 'AI / NLP',
        configured: hasGemini,
        mode: hasGemini ? 'LIVE' : 'UNCONFIGURED',
        description: 'Powers XIPHOS Intelligence Assistant, threat explanations, and automated log summaries.',
      },
      {
        id: 'nvd',
        name: 'NIST National Vulnerability Database (NVD API 2.0)',
        category: 'Vulnerability Intel',
        configured: true,
        mode: hasNvdKey ? 'LIVE' : 'PUBLIC_API',
        description: hasNvdKey
          ? 'Authenticated NVD API 2.0 live CVE intelligence.'
          : 'Public NVD API 2.0 active (rate-limited; set NVD_API_KEY for higher throughput).',
        envVar: 'NVD_API_KEY',
      },
      {
        id: 'cisa-kev',
        name: 'CISA Known Exploited Vulnerabilities (KEV)',
        category: 'Vulnerability Intel',
        configured: true,
        mode: 'PUBLIC_API',
        description: 'Direct federal JSON feed of actively exploited CVEs.',
      },
      {
        id: 'virustotal',
        name: 'VirusTotal v3 Reputation API',
        category: 'Malware & Hash Intel',
        configured: hasVT,
        mode: hasVT ? 'LIVE' : 'UNCONFIGURED',
        description: 'Multi-engine file hash, URL, and domain reputation lookups.',
        envVar: 'VIRUSTOTAL_API_KEY',
      },
      {
        id: 'otx',
        name: 'AlienVault OTX Threat Exchange',
        category: 'Threat Intelligence',
        configured: hasOtx,
        mode: hasOtx ? 'LIVE' : 'UNCONFIGURED',
        description: 'Community threat pulses, IOCs, and adversary indicators.',
        envVar: 'OTX_API_KEY',
      },
      {
        id: 'abuseipdb',
        name: 'AbuseIPDB IP Reputation',
        category: 'Network Reputation',
        configured: hasAbuse,
        mode: hasAbuse ? 'LIVE' : 'UNCONFIGURED',
        description: 'Real-time malicious IP confidence scores and abuse reports.',
        envVar: 'ABUSEIPDB_API_KEY',
      },
      {
        id: 'smtp',
        name: 'SMTP Alert Delivery Service',
        category: 'Notifications',
        configured: hasSmtp,
        mode: hasSmtp ? 'LIVE' : 'UNCONFIGURED',
        description: 'Automated outbound email alerting for critical SOC incidents.',
        envVar: 'SMTP_HOST',
      },
      {
        id: 'webhooks',
        name: 'Real-Time Slack Alert Webhooks',
        category: 'Alerting',
        configured: hasSlackWebhook,
        mode: hasSlackWebhook ? 'LIVE' : 'PUBLIC_API',
        description: 'Pushes real-time critical alerts to configured Slack channels.',
        envVar: 'SLACK_WEBHOOK_URL',
      },
    ];

    res.json({ integrations, wsConnectedClients: wsClients.size, checkedAt: new Date().toISOString() });
  });

  // Broadcast live event endpoint (for SOC telemetry ingestion or controlled demo drills)
  const broadcastSchema = z.object({
    type: z.enum(ALLOWED_BROADCAST_TYPES),
    payload: z.record(z.string(), z.unknown()).refine(
      (obj) => JSON.stringify(obj).length <= 16_384,
      'Broadcast payload exceeds 16 KB limit'
    ),
  });

  app.post('/api/events/broadcast', rateLimit(40, 60_000), (req, res) => {
    const parsed = broadcastSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid event payload' });
    }
    broadcastEvent(parsed.data.type, parsed.data.payload);
    res.json({ broadcasted: true, recipients: wsClients.size });
  });

  // ---------------- ML EVALUATION ----------------
  const mlEvalSchema = z.object({
    algorithm: z.enum([
      'IsolationForest',
      'RandomForest',
      'LogisticRegression',
      'KMeansClustering',
      'StatisticalZScore',
    ]),
    dataset: z.enum(['CIC-IDS2017', 'CSE-CIC-IDS2018', 'UNSW-NB15', 'NSL-KDD', 'UPLOADED']),
    threshold: z.number().min(0.1).max(0.95).optional(),
    rawDataset: z.string().max(1_500_000).optional(),
    format: z.enum(['csv', 'json']).optional(),
  });

  app.post('/api/ml/evaluate', (req, res) => {
    const parsed = mlEvalSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid ML evaluation parameters.' });
    }
    try {
      const { algorithm, dataset, threshold, rawDataset, format } = parsed.data;
      let records;
      let dataState: 'DEMO' | 'ANALYZED' = 'DEMO';
      let datasetLabel: string = dataset;

      if (dataset === 'UPLOADED') {
        if (!rawDataset?.trim()) {
          return res.status(400).json({ error: 'Upload a CSV or JSON feature dataset before evaluating.' });
        }
        records = parseFeatureDataset(rawDataset, format ?? 'csv');
        if (records.length < 12) {
          return res.status(400).json({
            error: 'Uploaded dataset must contain at least 12 valid rows for train/test evaluation.',
          });
        }
        dataState = 'ANALYZED';
        datasetLabel = 'Uploaded Security Dataset';
      } else {
        records = generateBenchmarkDataset(dataset, 200);
        datasetLabel = `${dataset} Benchmark Subset`;
      }

      const evaluation = evaluateMLModel(algorithm, records, datasetLabel, dataState, threshold);
      res.json(evaluation);
    } catch (err) {
      console.error('ML evaluation error:', err);
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to process dataset for ML evaluation.',
      });
    }
  });

  // ---------------- PHISHING & URL DETECTION ----------------
  const urlSchema = z.object({
    url: z.string().min(3).max(2048),
  });

  app.post('/api/analyze/url', async (req, res) => {
    const parsed = urlSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Please provide a valid URL or domain name.' });
    }
    try {
      const externalIntel: { source: string; configured: boolean; verdict: string }[] = [];
      const vtKey = isConfiguredSecret(process.env.VIRUSTOTAL_API_KEY)
        ? process.env.VIRUSTOTAL_API_KEY!.trim()
        : null;
      const otxKey = isConfiguredSecret(process.env.OTX_API_KEY)
        ? process.env.OTX_API_KEY!.trim()
        : null;

      const preliminary = analyzePhishingUrl(parsed.data.url);
      const safeToQueryExternal = !isPrivateOrRestrictedHost(preliminary.normalizedDomain);

      if (vtKey && safeToQueryExternal) {
        try {
          const urlId = Buffer.from(preliminary.inputUrl).toString('base64url');
          const vtResp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
            headers: { 'x-apikey': vtKey },
            signal: AbortSignal.timeout(6000),
          });
          if (vtResp.ok) {
            const vtData = (await vtResp.json()) as {
              data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
            };
            const stats = vtData.data?.attributes?.last_analysis_stats;
            externalIntel.push({
              source: 'VirusTotal v3',
              configured: true,
              verdict: `${stats?.malicious ?? 0} malicious, ${stats?.suspicious ?? 0} suspicious detections`,
            });
          } else {
            externalIntel.push({
              source: 'VirusTotal v3',
              configured: true,
              verdict: `No existing report (HTTP ${vtResp.status})`,
            });
          }
        } catch {
          externalIntel.push({
            source: 'VirusTotal v3',
            configured: true,
            verdict: 'Lookup timed out or temporarily unavailable',
          });
        }
      } else {
        externalIntel.push({
          source: 'VirusTotal v3',
          configured: false,
          verdict: 'Unconfigured (set VIRUSTOTAL_API_KEY in backend environment)',
        });
      }

      if (otxKey && safeToQueryExternal) {
        try {
          const otxResp = await fetch(
            `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(preliminary.normalizedDomain)}/general`,
            { headers: { 'X-OTX-API-KEY': otxKey }, signal: AbortSignal.timeout(6000) }
          );
          if (otxResp.ok) {
            const otxData = (await otxResp.json()) as { pulse_info?: { count?: number } };
            const pulses = otxData.pulse_info?.count ?? 0;
            externalIntel.push({
              source: 'AlienVault OTX',
              configured: true,
              verdict: pulses > 0 ? `Referenced in ${pulses} threat pulse(s)` : 'No OTX threat pulses found',
            });
          }
        } catch {
          externalIntel.push({
            source: 'AlienVault OTX',
            configured: true,
            verdict: 'Lookup unavailable',
          });
        }
      } else {
        externalIntel.push({
          source: 'AlienVault OTX',
          configured: false,
          verdict: 'Unconfigured (set OTX_API_KEY in backend environment)',
        });
      }

      const report = analyzePhishingUrl(parsed.data.url, externalIntel);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to analyze URL.',
      });
    }
  });

  // ---------------- MALWARE STATIC ANALYSIS (PASSIVE, MEMORY-ONLY) ----------------
  app.post('/api/analyze/malware', rateLimit(25, 60_000), upload.single('file'), async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded. Select a file up to 15 MB.' });
      }
      const buffer = req.file.buffer;
      const safeName = sanitizeFileName(req.file.originalname);

      const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
      const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
      const md5 = crypto.createHash('md5').update(buffer).digest('hex');

      let virusTotal: {
        configured: boolean;
        status: string;
        maliciousCount?: number;
        suspiciousCount?: number;
        harmlessCount?: number;
        permalink?: string;
      } = {
        configured: false,
        status: 'Unconfigured (set VIRUSTOTAL_API_KEY on server to enable live hash lookups)',
      };

      const vtKey = isConfiguredSecret(process.env.VIRUSTOTAL_API_KEY)
        ? process.env.VIRUSTOTAL_API_KEY!.trim()
        : null;
      if (vtKey) {
        try {
          const vtResp = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
            headers: { 'x-apikey': vtKey },
            signal: AbortSignal.timeout(7000),
          });
          if (vtResp.ok) {
            const vtJson = (await vtResp.json()) as {
              data?: {
                attributes?: {
                  last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number };
                };
              };
            };
            const stats = vtJson.data?.attributes?.last_analysis_stats;
            virusTotal = {
              configured: true,
              status: 'Live VirusTotal hash match retrieved',
              maliciousCount: stats?.malicious ?? 0,
              suspiciousCount: stats?.suspicious ?? 0,
              harmlessCount: stats?.harmless ?? 0,
              permalink: `https://www.virustotal.com/gui/file/${sha256}`,
            };
          } else if (vtResp.status === 404) {
            virusTotal = {
              configured: true,
              status: 'Hash not found in VirusTotal database',
              maliciousCount: 0,
              suspiciousCount: 0,
            };
          } else {
            virusTotal = {
              configured: true,
              status: `VirusTotal returned HTTP ${vtResp.status}`,
            };
          }
        } catch {
          virusTotal = {
            configured: true,
            status: 'VirusTotal lookup timed out',
          };
        }
      }

      const report = analyzeFileStatic({
        fileName: safeName,
        bytes: new Uint8Array(buffer),
        sha256,
        sha1,
        md5,
        virusTotal,
      });

      // Optional Gemini AI summary grounded strictly in extracted static facts
      const ai = getGeminiClient();
      if (ai) {
        try {
          const aiResp = await ai.models.generateContent({
            model: 'gemini-4-hydrogen',
            contents: `Provide a concise 3-sentence defensive cybersecurity summary for this passive static file analysis. Do NOT invent dynamic sandbox behavior or unverified facts.\nFile: ${report.fileName}\nDetected Type: ${report.detectedType}\nSignature Match: ${report.signatureMatch}\nSize: ${report.fileSizeBytes} bytes\nEntropy: ${report.entropy}/8.0\nRisk Score: ${report.riskScore}/100 (${report.riskLevel})\nIndicators: ${report.indicators.join('; ')}`,
          });
          if (aiResp.text) {
            report.aiSummary = aiResp.text.trim();
          }
        } catch (aiErr) {
          console.error('Gemini malware summary error:', aiErr);
        }
      }

      res.json(report);
    } catch (err) {
      console.error('Malware analysis failed:', err);
      res.status(500).json({ error: 'File static analysis failed.' });
    }
  });

  // ---------------- SECURITY LOG ANALYZER ----------------
  const logSchema = z.object({
    content: z.string().min(5).max(1_500_000),
    dataState: z.enum(['ANALYZED', 'DEMO']).optional(),
  });

  app.post('/api/analyze/logs', (req, res) => {
    const parsed = logSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Provide non-empty log content (max 1.5 MB).' });
    }
    const result = analyzeSecurityLogs(parsed.data.content, parsed.data.dataState ?? 'ANALYZED');
    res.json(result);
  });

  // ---------------- NETWORK FLOW ANALYZER ----------------
  const netSchema = z.object({
    content: z.string().min(5).max(1_500_000),
    format: z.enum(['csv', 'json', 'zeek', 'suricata']),
  });

  app.post('/api/analyze/network', (req, res) => {
    const parsed = netSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Provide valid network flow content and format.' });
    }
    try {
      const flows = parseAndAnalyzeNetworkFlows(parsed.data.content, parsed.data.format);
      if (flows.length === 0) {
        return res.status(400).json({ error: 'No valid flow records parsed. Check format and headers.' });
      }
      res.json({
        count: flows.length,
        suspiciousCount: flows.filter((f) => f.suspicious).length,
        flows,
        analyzedAt: new Date().toISOString(),
      });
    } catch {
      res.status(400).json({ error: 'Unable to parse network flow payload. Verify CSV/JSON/Zeek/Suricata syntax.' });
    }
  });

  // ---------------- LIVE VULNERABILITY & THREAT INTEL PROXIES ----------------
  app.get('/api/intel/cve', async (req, res) => {
    const queryStr = String(req.query.q ?? '').trim().slice(0, 120);
    if (!queryStr) {
      return res.status(400).json({ error: 'Provide a CVE ID or software keyword to query NVD.' });
    }
    try {
      const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(queryStr);
      const endpoint = isCveId
        ? `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(queryStr.toUpperCase())}`
        : `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(queryStr)}&resultsPerPage=12`;

      const headers: Record<string, string> = { 'User-Agent': 'XIPHOS-SOC/1.0' };
      if (isConfiguredSecret(process.env.NVD_API_KEY)) {
        headers['apiKey'] = process.env.NVD_API_KEY!.trim();
      }

      const resp = await fetch(endpoint, { headers, signal: AbortSignal.timeout(9000) });
      if (!resp.ok) {
        return res.status(502).json({
          error: `NVD API returned HTTP ${resp.status}. Live NVD lookups may be rate-limited without NVD_API_KEY.`,
          source: 'NIST NVD API 2.0',
          liveAvailable: false,
        });
      }
      const data = (await resp.json()) as {
        vulnerabilities?: Array<{
          cve: {
            id: string;
            published: string;
            descriptions?: Array<{ lang: string; value: string }>;
            metrics?: {
              cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
              cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
            };
            references?: Array<{ url: string }>;
          };
        }>;
      };

      const records: VulnerabilityRecord[] = (data.vulnerabilities ?? []).map((entry) => {
        const cve = entry.cve;
        const metric =
          cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const score = metric?.baseScore ?? 5.0;
        const sevRaw = (metric?.baseSeverity ?? (score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW')).toUpperCase();
        const severity: VulnerabilityRecord['severity'] =
          sevRaw === 'CRITICAL' ? 'Critical' : sevRaw === 'HIGH' ? 'High' : sevRaw === 'MEDIUM' ? 'Medium' : 'Low';
        const desc =
          cve.descriptions?.find((d) => d.lang === 'en')?.value ?? 'No English description provided by NVD.';
        return {
          id: `NVD-${cve.id}`,
          cveId: cve.id,
          description: desc,
          severity,
          cvssScore: score,
          cvssVector: metric?.vectorString,
          affectedSoftware: queryStr,
          publishedDate: cve.published?.slice(0, 10) ?? 'Unknown',
          kevListed: false,
          remediation: 'Review vendor security advisory and apply patched release immediately.',
          references: (cve.references ?? [])
            .map((r) => sanitizeExternalUrl(r.url))
            .filter((u): u is string => Boolean(u))
            .slice(0, 3),
          source: 'NIST NVD API 2.0',
          dataState: 'LIVE',
        };
      });

      res.json({
        source: 'NIST NVD API 2.0',
        lastUpdated: new Date().toISOString(),
        count: records.length,
        vulnerabilities: records,
      });
    } catch (err) {
      res.status(503).json({
        error: 'Unable to reach NIST NVD API 2.0 from current network environment.',
        source: 'NIST NVD API 2.0',
        liveAvailable: false,
      });
    }
  });

  app.get('/api/intel/kev', async (_req, res) => {
    try {
      const result = await fetchCisaKev();
      res.json({
        source: 'CISA Known Exploited Vulnerabilities Catalog',
        lastUpdated: result.fetchedAt,
        count: result.vulnerabilities.length,
        vulnerabilities: result.vulnerabilities,
      });
    } catch {
      res.status(503).json({
        error: 'Unable to reach CISA KEV live feed right now.',
        source: 'CISA Known Exploited Vulnerabilities Catalog',
        liveAvailable: false,
      });
    }
  });

  const intelLookupSchema = z.object({
    type: z.enum(['ip', 'domain', 'hash']),
    value: z.string().min(3).max(256),
  });

  app.post('/api/intel/lookup', rateLimit(40, 60_000), async (req, res) => {
    const parsed = intelLookupSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Provide a valid IP, domain, or file hash.' });
    }
    const { type, value } = parsed.data;
    const validation = validateIndicator(type, value);
    if (!validation.valid) {
      return res.status(400).json({ error: validation.error || 'Invalid threat indicator format.' });
    }
    const trimmed = validation.normalized;
    const results: Array<{
      source: string;
      configured: boolean;
      dataState: 'LIVE' | 'ANALYZED';
      status: string;
      riskSignal: 'Malicious' | 'Suspicious' | 'Clean' | 'Unknown';
      details: string;
      checkedAt: string;
    }> = [];

    const now = new Date().toISOString();

    if (type === 'ip') {
      const restricted = isPrivateOrRestrictedHost(trimmed);
      results.push({
        source: 'XIPHOS Network Classification',
        configured: true,
        dataState: 'ANALYZED',
        status: restricted ? 'Private / RFC1918 / Loopback Address' : 'Public Routable IPv4/IPv6',
        riskSignal: 'Clean',
        details: restricted
          ? 'Internal/non-routable IP scope; external reputation lookups skipped.'
          : 'Publicly routable address eligible for external threat reputation checks.',
        checkedAt: now,
      });

      const abuseKey = isConfiguredSecret(process.env.ABUSEIPDB_API_KEY)
        ? process.env.ABUSEIPDB_API_KEY!.trim()
        : null;
      if (abuseKey && !restricted) {
        try {
          const resp = await fetch(
            `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(trimmed)}&maxAgeInDays=90`,
            { headers: { Key: abuseKey, Accept: 'application/json' }, signal: AbortSignal.timeout(6000) }
          );
          if (resp.ok) {
            const j = (await resp.json()) as { data?: { abuseConfidenceScore?: number; totalReports?: number; isp?: string } };
            const score = j.data?.abuseConfidenceScore ?? 0;
            results.push({
              source: 'AbuseIPDB',
              configured: true,
              dataState: 'LIVE',
              status: `Confidence Score: ${score}%`,
              riskSignal: score >= 60 ? 'Malicious' : score >= 20 ? 'Suspicious' : 'Clean',
              details: `${j.data?.totalReports ?? 0} reports in last 90 days. ISP: ${j.data?.isp ?? 'Unknown'}.`,
              checkedAt: now,
            });
          }
        } catch {
          results.push({
            source: 'AbuseIPDB',
            configured: true,
            dataState: 'LIVE',
            status: 'Request failed',
            riskSignal: 'Unknown',
            details: 'AbuseIPDB API temporarily unreachable.',
            checkedAt: now,
          });
        }
      } else {
        results.push({
          source: 'AbuseIPDB',
          configured: false,
          dataState: 'ANALYZED',
          status: 'Not configured',
          riskSignal: 'Unknown',
          details: 'Set ABUSEIPDB_API_KEY in server environment for live AbuseIPDB reputation.',
          checkedAt: now,
        });
      }
    }

    if (type === 'domain') {
      const phish = analyzePhishingUrl(trimmed);
      results.push({
        source: 'XIPHOS Static Domain Intelligence',
        configured: true,
        dataState: 'ANALYZED',
        status: `${phish.classification} (${phish.riskScore}/100)`,
        riskSignal: phish.classification === 'Malicious' ? 'Malicious' : phish.classification === 'Suspicious' ? 'Suspicious' : 'Clean',
        details: phish.explanation,
        checkedAt: now,
      });
    }

    if (type === 'hash') {
      const hashType = trimmed.length === 64 ? 'SHA-256' : trimmed.length === 40 ? 'SHA-1' : 'MD5';
      results.push({
        source: 'XIPHOS Hash Validator',
        configured: true,
        dataState: 'ANALYZED',
        status: `Valid ${hashType} Digest`,
        riskSignal: 'Unknown',
        details: `Cryptographic ${hashType} format validated.`,
        checkedAt: now,
      });
    }

    const vtKey = isConfiguredSecret(process.env.VIRUSTOTAL_API_KEY)
      ? process.env.VIRUSTOTAL_API_KEY!.trim()
      : null;
    if (vtKey && (type === 'hash' || type === 'domain' || (type === 'ip' && !isPrivateOrRestrictedHost(trimmed)))) {
      try {
        const pathSeg = type === 'hash' ? 'files' : type === 'domain' ? 'domains' : 'ip_addresses';
        const resp = await fetch(
          `https://www.virustotal.com/api/v3/${pathSeg}/${encodeURIComponent(trimmed)}`,
          { headers: { 'x-apikey': vtKey }, signal: AbortSignal.timeout(6000) }
        );
        if (resp.ok) {
          const j = (await resp.json()) as {
            data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
          };
          const mal = j.data?.attributes?.last_analysis_stats?.malicious ?? 0;
          const sus = j.data?.attributes?.last_analysis_stats?.suspicious ?? 0;
          results.push({
            source: 'VirusTotal v3',
            configured: true,
            dataState: 'LIVE',
            status: `${mal} malicious / ${sus} suspicious`,
            riskSignal: mal > 0 ? 'Malicious' : sus > 0 ? 'Suspicious' : 'Clean',
            details: `Live multi-vendor reputation check retrieved from VirusTotal v3.`,
            checkedAt: now,
          });
        } else {
          results.push({
            source: 'VirusTotal v3',
            configured: true,
            dataState: 'LIVE',
            status: `HTTP ${resp.status}`,
            riskSignal: 'Unknown',
            details: 'Indicator not found or rate limited by VirusTotal.',
            checkedAt: now,
          });
        }
      } catch {
        results.push({
          source: 'VirusTotal v3',
          configured: true,
          dataState: 'LIVE',
          status: 'Unavailable',
          riskSignal: 'Unknown',
          details: 'VirusTotal lookup timed out.',
          checkedAt: now,
        });
      }
    } else {
      results.push({
        source: 'VirusTotal v3',
        configured: false,
        dataState: 'ANALYZED',
        status: 'Not configured',
        riskSignal: 'Unknown',
        details: 'Set VIRUSTOTAL_API_KEY on server for live reputation queries.',
        checkedAt: now,
      });
    }

    const hasOtx = isConfiguredSecret(process.env.OTX_API_KEY);
    results.push({
      source: 'AlienVault OTX',
      configured: hasOtx,
      dataState: hasOtx ? 'LIVE' : 'ANALYZED',
      status: hasOtx ? 'Configured' : 'Not configured',
      riskSignal: 'Unknown',
      details: hasOtx
        ? 'OTX integration active.'
        : 'Set OTX_API_KEY on server to correlate indicator pulses.',
      checkedAt: now,
    });

    res.json({ query: trimmed, type, checkedAt: now, results });
  });

  // ---------------- GEMINI AI THREAT EXPLANATION ----------------
  const explainSchema = z.object({
    threat: z.object({
      title: z.string().max(240),
      category: z.string().max(80),
      severity: z.string().max(32),
      sourceIp: z.string().max(80),
      targetAsset: z.string().max(140),
      mlModel: z.string().max(100),
      confidence: z.number(),
      evidenceSummary: z.string().max(2000),
      dataState: z.string().max(20),
    }),
  });

  app.post('/api/ai/explain', rateLimit(25, 60_000), async (req, res) => {
    const parsed = explainSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid threat payload for AI explanation.' });
    }
    const ai = getGeminiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'Gemini AI service is not configured. Check GEMINI_API_KEY in Settings > Secrets.',
      });
    }
    const t = parsed.data.threat;
    try {
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Analyze this detected security threat and produce an accurate defensive SOC explanation strictly grounded in the provided evidence. Do NOT invent unverified logs, forensic artifacts, or external threat intelligence.\n\nThreat Record:\n- Title: ${t.title}\n- Category: ${t.category}\n- Severity: ${t.severity}\n- Source IP: ${t.sourceIp}\n- Target Asset: ${t.targetAsset}\n- Detection Engine: ${t.mlModel} (${t.confidence}% confidence)\n- Data State: ${t.dataState}\n- Verified Evidence: ${t.evidenceSummary}`,
        config: {
          systemInstruction:
            'You are XIPHOS Threat Explainer, a senior defensive cybersecurity analyst. Clearly distinguish verified evidence from analytical assessment. Never invent scan results or nonexistent indicators.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              whatHappened: { type: Type.STRING, description: 'Clear summary of what occurred.' },
              whySuspicious: { type: Type.STRING, description: 'Why this pattern deviates from safe baseline behavior.' },
              threatType: { type: Type.STRING, description: 'Threat classification and MITRE ATT&CK tactic context.' },
              severityAssessment: { type: Type.STRING, description: 'Impact and urgency assessment.' },
              supportingEvidence: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Concrete verified evidence items cited from the input.',
              },
              recommendedActions: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Prioritized defensive containment and remediation steps.',
              },
            },
            required: [
              'whatHappened',
              'whySuspicious',
              'threatType',
              'severityAssessment',
              'supportingEvidence',
              'recommendedActions',
            ],
          },
        },
      });

      const structured = JSON.parse((response.text ?? '{}').trim());
      res.json({
        ...structured,
        generatedBy: 'Gemini AI (XIPHOS Analytical Layer)',
        disclaimer:
          'AI-generated analytical explanation. Always validate against verified raw detection telemetry and host logs before executing disruptive containment.',
        generatedAt: new Date().toISOString(),
      });
    } catch (err) {
      console.error('Gemini explain error:', err);
      res.status(502).json({
        error: 'Gemini AI explanation failed. Please verify your API key in Settings > Secrets and try again.',
      });
    }
  });

  // ---------------- XIPHOS INTELLIGENCE CONVERSATIONAL ASSISTANT ----------------
  const chatSchema = z.object({
    message: z.string().min(1).max(4000),
    history: z
      .array(
        z.object({
          role: z.enum(['user', 'assistant']),
          content: z.string().max(4000),
        })
      )
      .max(20)
      .optional(),
    socContext: z
      .object({
        healthScore: z.number(),
        activeThreatsCount: z.number(),
        openIncidentsCount: z.number(),
        topThreats: z.array(z.string()).max(10),
        topIncidents: z.array(z.string()).max(10),
        userRole: z.string(),
      })
      .optional(),
  });

  app.post('/api/ai/assistant', rateLimit(30, 60_000), async (req, res) => {
    const parsed = chatSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Please enter a valid security question.' });
    }
    const ai = getGeminiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'XIPHOS Intelligence requires a valid GEMINI_API_KEY configured in Settings > Secrets.',
      });
    }

    const { message, history = [], socContext } = parsed.data;
    const contextBlock = socContext
      ? `\nCURRENT AUTHORIZED XIPHOS WORKSPACE CONTEXT (Operator Role: ${socContext.userRole}):\n- Security Health Score: ${socContext.healthScore}/100\n- Active Threats: ${socContext.activeThreatsCount}\n- Open Incidents: ${socContext.openIncidentsCount}\n- Recent Threats: ${socContext.topThreats.join(' | ') || 'None'}\n- Active Incidents: ${socContext.topIncidents.join(' | ') || 'None'}\n`
      : '';

    const transcript = history
      .slice(-8)
      .map((m) => `${m.role === 'user' ? 'Analyst' : 'XIPHOS Intelligence'}: ${m.content}`)
      .join('\n');

    try {
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `${transcript ? `${transcript}\n` : ''}Analyst: ${message}`,
        config: {
          systemInstruction: `You are XIPHOS Intelligence, an enterprise defensive cybersecurity AI analyst embedded inside the XIPHOS SOC platform.
Rules:
1. Prioritize defensive cybersecurity, incident triage, log analysis, CVE explanation, hardening, and incident response reporting.
2. NEVER invent scan results, live threat intelligence hits, fake CVEs, or security incidents that are not present in the provided context.
3. If the user asks about an IP, URL, file, or CVE not in your context, explain the defensive concepts accurately and instruct them to run the dedicated XIPHOS Phishing, Malware, Vulnerability, or Threat Intel module for verified analysis.
4. Clearly label your guidance as AI-assisted analysis distinct from raw telemetry.
5. Keep formatting crisp with clear headings and bullet points.${contextBlock}`,
        },
      });

      res.json({
        reply: response.text?.trim() || 'Unable to generate a response. Please retry.',
        model: 'gemini-4-hydrogen',
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      console.error('Gemini assistant error:', err);
      res.status(502).json({
        error: 'XIPHOS Intelligence encountered an upstream Gemini API error. Check your API key in Settings > Secrets.',
      });
    }
  });

  // ---------------- AI LOG SUMMARY ----------------
  const logSummarySchema = z.object({
    totalLines: z.number(),
    suspiciousCount: z.number(),
    privilegeEscalations: z.number(),
    ransomwareIndicators: z.number(),
    clusters: z.array(z.string()).max(20),
  });

  app.post('/api/ai/analyze-logs', rateLimit(20, 60_000), async (req, res) => {
    const parsed = logSummarySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid log analysis summary request.' });
    }
    const ai = getGeminiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'Gemini AI is not configured in Settings > Secrets.',
      });
    }
    try {
      const d = parsed.data;
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Generate a concise SOC incident summary and 4 prioritized defensive actions based strictly on these parsed log findings:\n- Total log entries parsed: ${d.totalLines}\n- Suspicious events flagged: ${d.suspiciousCount}\n- Privilege escalation indicators: ${d.privilegeEscalations}\n- Ransomware indicators: ${d.ransomwareIndicators}\n- Correlated clusters: ${d.clusters.join(' | ') || 'None'}`,
        config: {
          systemInstruction:
            'You are XIPHOS Log Intelligence. Only reference the metrics and clusters provided. Do not fabricate additional IP addresses or logs.',
        },
      });
      res.json({ summary: response.text?.trim() || '', generatedAt: new Date().toISOString() });
    } catch (err) {
      console.error('Gemini log summary error:', err);
      res.status(502).json({ error: 'Failed to generate AI log summary.' });
    }
  });

  // ---------------- AI EXECUTIVE SUMMARY BRIEF FOR AUTOMATED PDF ----------------
  const execSummarySchema = z.object({
    organizationName: z.string().min(1).max(160),
    reportingPeriod: z.string().min(1).max(80),
    healthScore: z.number().min(0).max(100),
    grade: z.string().max(4),
    totalThreats: z.number().int().min(0),
    criticalThreats: z.number().int().min(0),
    highThreats: z.number().int().min(0),
    mitigationRatePct: z.number().min(0).max(100),
    openIncidents: z.number().int().min(0),
    p1Incidents: z.number().int().min(0),
    kevCount: z.number().int().min(0),
    totalCves: z.number().int().min(0),
    authorizedAssets: z.number().int().min(0),
    topThreats: z.array(z.string().max(260)).max(8),
    topIncidents: z.array(z.string().max(260)).max(6),
  });

  app.post('/api/ai/executive-summary', rateLimit(20, 60_000), async (req, res) => {
    const parsed = execSummarySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid executive summary telemetry payload.' });
    }
    const ai = getGeminiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'Gemini AI is not configured in Settings > Secrets.',
      });
    }
    const d = parsed.data;
    try {
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Write a crisp board-level cybersecurity executive summary grounded STRICTLY in these verified XIPHOS telemetry metrics. Do NOT invent incidents, CVEs, or numbers not listed below.

Organization: ${d.organizationName}
Reporting Period: ${d.reportingPeriod}
Security Health Score: ${d.healthScore}/100 (Grade ${d.grade})
Threats Tracked: ${d.totalThreats} total (${d.criticalThreats} Critical, ${d.highThreats} High), Mitigation Rate: ${d.mitigationRatePct}%
Incident Queue: ${d.openIncidents} active (${d.p1Incidents} Priority-1)
Vulnerability Exposure: ${d.totalCves} tracked CVEs (${d.kevCount} listed in federal CISA KEV)
Authorized Assets Monitored: ${d.authorizedAssets}
Top Active Detections: ${d.topThreats.join(' | ') || 'None'}
Active Incidents: ${d.topIncidents.join(' | ') || 'None'}`,
        config: {
          systemInstruction:
            'You are XIPHOS Executive Intelligence, a CISO-level defensive security briefing generator. Keep language concise, factual, executive-ready, and strictly grounded in the provided figures.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              boardHeadline: {
                type: Type.STRING,
                description: 'Single sharp one-sentence executive headline summarizing current risk posture.',
              },
              executiveNarrative: {
                type: Type.STRING,
                description: 'Concise 3-4 sentence CISO-level narrative summarizing posture, threat activity, and response status.',
              },
              keyRiskHighlights: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3 to 4 crisp bullet points highlighting top verified risks.',
              },
              strategicPriorities: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3 to 4 prioritized defensive actions ordered by urgency.',
              },
              outlookStatement: {
                type: Type.STRING,
                description: 'Short 1-2 sentence forward-looking risk posture outlook.',
              },
            },
            required: [
              'boardHeadline',
              'executiveNarrative',
              'keyRiskHighlights',
              'strategicPriorities',
              'outlookStatement',
            ],
          },
        },
      });

      const structured = JSON.parse((response.text ?? '{}').trim());
      res.json({
        ...structured,
        generatedBy: 'Gemini AI (XIPHOS Executive Intelligence)',
        generatedAt: new Date().toISOString(),
      });
    } catch (err) {
      console.error('Gemini executive summary error:', err);
      res.status(502).json({ error: 'Failed to synthesize AI executive summary.' });
    }
  });

  // ---------------- REAL-TIME ALERT WEBHOOK DISPATCH (SLACK) ----------------
  const webhookTargetSchema = z.object({
    id: z.string().min(1).max(120),
    provider: z.enum(['slack']),
    label: z.string().min(1).max(120),
    endpointUrl: z.string().min(1).max(2048),
  });

  const webhookAlertSchema = z.object({
    id: z.string().min(1).max(128),
    title: z.string().min(1).max(240),
    severity: z.enum(['Critical', 'High', 'Medium', 'Low']),
    category: z.string().min(1).max(80),
    sourceIp: z.string().max(80),
    targetAsset: z.string().max(160),
    dataState: z.enum(['LIVE', 'ANALYZED', 'DEMO']),
    confidence: z.number().min(0).max(100),
    evidenceSummary: z.string().max(2000),
    organizationName: z.string().min(1).max(160),
    timestamp: z.string().max(64),
  });

  const webhookDispatchSchema = z.object({
    webhooks: z.array(webhookTargetSchema).min(1).max(10),
    alert: webhookAlertSchema,
  });

  async function deliverSingleWebhook(
    target: z.infer<typeof webhookTargetSchema>,
    alert: z.infer<typeof webhookAlertSchema>
  ): Promise<WebhookDeliveryLog> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const maskedTarget = maskWebhookSecret(target.endpointUrl);

    const validation = validateWebhookTarget(target.provider, target.endpointUrl);
    if (!validation.valid || !validation.normalizedUrl) {
      return {
        id: `WDL-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        webhookId: target.id,
        provider: target.provider,
        channelLabel: target.label,
        maskedTarget,
        alertTitle: alert.title,
        severity: alert.severity,
        outcome: 'Failed',
        latencyMs: Date.now() - started,
        message: validation.error || 'Webhook destination rejected by security policy.',
        timestamp: nowIso,
      };
    }

    const body = buildProviderWebhookPayload(target.provider, alert);

    try {
      const resp = await fetch(validation.normalizedUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'XIPHOS-SOC-Alerts/1.0',
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(7000),
      });

      const latencyMs = Date.now() - started;
      if (resp.ok) {
        return {
          id: `WDL-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          webhookId: target.id,
          provider: target.provider,
          channelLabel: target.label,
          maskedTarget,
          alertTitle: alert.title,
          severity: alert.severity,
          outcome: 'Delivered',
          httpStatus: resp.status,
          latencyMs,
          message: `Accepted by ${target.provider} (HTTP ${resp.status}).`,
          timestamp: nowIso,
        };
      }

      return {
        id: `WDL-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        webhookId: target.id,
        provider: target.provider,
        channelLabel: target.label,
        maskedTarget,
        alertTitle: alert.title,
        severity: alert.severity,
        outcome: 'Failed',
        httpStatus: resp.status,
        latencyMs,
        message: `Slack returned HTTP ${resp.status}. Verify the incoming webhook URL is active.`,
        timestamp: nowIso,
      };
    } catch (err) {
      const latencyMs = Date.now() - started;
      const errMsg = err instanceof Error && err.name === 'TimeoutError'
        ? 'Webhook request timed out after 7s.'
        : 'Unable to reach remote webhook endpoint from server environment.';
      return {
        id: `WDL-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        webhookId: target.id,
        provider: target.provider,
        channelLabel: target.label,
        maskedTarget,
        alertTitle: alert.title,
        severity: alert.severity,
        outcome: 'Failed',
        latencyMs,
        message: errMsg,
        timestamp: nowIso,
      };
    }
  }

  app.post('/api/webhooks/test', rateLimit(20, 60_000), async (req, res) => {
    const schema = z.object({
      webhook: webhookTargetSchema,
      organizationName: z.string().min(1).max(160).default('XIPHOS Security Operations'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid webhook test configuration.' });
    }

    const { webhook, organizationName } = parsed.data;
    const validation = validateWebhookTarget(webhook.provider, webhook.endpointUrl);
    if (!validation.valid) {
      return res.status(400).json({ error: validation.error });
    }

    const testAlert: z.infer<typeof webhookAlertSchema> = {
      id: `TEST-${Date.now().toString().slice(-6)}`,
      title: 'XIPHOS Critical Alert Webhook Verification Test',
      severity: 'Critical',
      category: 'Behavioral Anomaly',
      sourceIp: '198.51.100.10',
      targetAsset: 'soc-webhook-verifier',
      dataState: 'DEMO',
      confidence: 100,
      evidenceSummary: `Controlled verification ping sent from XIPHOS Settings to ${webhook.label} (${webhook.provider}).`,
      organizationName,
      timestamp: new Date().toISOString(),
    };

    const delivery = await deliverSingleWebhook(webhook, testAlert);
    res.json({ delivery });
  });

  app.post('/api/webhooks/dispatch', rateLimit(40, 60_000), async (req, res) => {
    const parsed = webhookDispatchSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid webhook dispatch payload.' });
    }

    const { webhooks, alert } = parsed.data;
    const deliveries = await Promise.all(webhooks.map((w) => deliverSingleWebhook(w, alert)));
    broadcastEvent('webhook:delivered', { count: deliveries.length, alertId: alert.id });
    res.json({ deliveries });
  });

  // Safe JSON error handler for /api so malformed JSON or Multer limits never leak stack traces
  app.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: 'Uploaded file exceeds the 15 MB security limit.' });
      }
      return res.status(400).json({ error: 'File upload rejected by security policy.' });
    }
    if (err instanceof SyntaxError && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON request payload.' });
    }
    res.status(500).json({ error: 'Internal security service error.' });
  });

  // ---------------- VITE MIDDLEWARE / STATIC PROD ----------------
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`XIPHOS server listening on http://0.0.0.0:${PORT} (WS at /ws)`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start XIPHOS server:', err);
  process.exit(1);
});
