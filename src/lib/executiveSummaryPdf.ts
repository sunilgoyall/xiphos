import { jsPDF } from 'jspdf';
import type {
  AuthorizedAsset,
  DataState,
  HealthScoreBreakdown,
  MalwareReport,
  NetworkFlow,
  PhishingReport,
  SecurityIncident,
  Severity,
  ThreatEvent,
  VulnerabilityRecord,
} from '../types/xiphos';

export type ReportingPeriod = 'Last 24 Hours' | 'Last 7 Days' | 'Last 30 Days' | 'Quarterly Board Review';
export type AutoExportCadence = 'off' | 'daily' | 'weekly' | 'monthly';

export interface ExecutiveAiBrief {
  boardHeadline: string;
  executiveNarrative: string;
  keyRiskHighlights: string[];
  strategicPriorities: string[];
  outlookStatement: string;
  generatedBy: string;
  generatedAt: string;
}

export interface ExecutiveSummaryInput {
  organizationName: string;
  generatedBy: string;
  reportingPeriod: ReportingPeriod;
  healthScore: HealthScoreBreakdown;
  threats: ThreatEvent[];
  incidents: SecurityIncident[];
  vulnerabilities: VulnerabilityRecord[];
  assets: AuthorizedAsset[];
  malwareReports: MalwareReport[];
  phishingReports: PhishingReport[];
  networkFlows: NetworkFlow[];
}

export interface ExecutiveSummaryData {
  generatedAt: string;
  reportingPeriod: ReportingPeriod;
  postureLabel: 'Critical Exposure' | 'Elevated Risk' | 'Guarded Posture' | 'Strong Posture';
  severityCounts: Record<Severity, number>;
  dataStateCounts: Record<DataState, number>;
  topCategories: { category: string; count: number }[];
  openIncidents: SecurityIncident[];
  resolvedIncidentsCount: number;
  p1IncidentsCount: number;
  kevVulnerabilities: VulnerabilityRecord[];
  criticalCveCount: number;
  averageCvss: number;
  maliciousFileCount: number;
  maliciousUrlCount: number;
  suspiciousFlowCount: number;
  blockedThreatCount: number;
  mitigationRatePct: number;
  executiveNarrative: string;
  keyRiskHighlights: string[];
  strategicPriorities: string[];
}

export interface ExecutiveExportRecord {
  id: string;
  filename: string;
  generatedAt: string;
  reportingPeriod: ReportingPeriod;
  trigger: 'Manual' | 'Automated Schedule';
  aiEnhanced: boolean;
  healthScore: number;
  grade: HealthScoreBreakdown['grade'];
}

export interface AutoExportScheduleConfig {
  enabled: boolean;
  cadence: AutoExportCadence;
  reportingPeriod: ReportingPeriod;
  includeAiNarrative: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
}

export function computeNextScheduledRun(cadence: AutoExportCadence, from: Date = new Date()): string | null {
  if (cadence === 'off') return null;
  const next = new Date(from.getTime());
  next.setMinutes(0, 0, 0);

  if (cadence === 'daily') {
    next.setDate(next.getDate() + 1);
    next.setHours(8, 0, 0, 0);
  } else if (cadence === 'weekly') {
    const day = next.getDay(); // 0=Sun, 1=Mon
    const daysUntilMon = day === 1 ? 7 : (8 - day) % 7 || 7;
    next.setDate(next.getDate() + daysUntilMon);
    next.setHours(8, 0, 0, 0);
  } else if (cadence === 'monthly') {
    next.setMonth(next.getMonth() + 1, 1);
    next.setHours(8, 0, 0, 0);
  }
  return next.toISOString();
}

export function buildExecutiveSummaryData(input: ExecutiveSummaryInput): ExecutiveSummaryData {
  const generatedAt = new Date().toISOString();

  const severityCounts: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  };
  const dataStateCounts: Record<DataState, number> = {
    LIVE: 0,
    ANALYZED: 0,
    DEMO: 0,
  };
  const categoryMap = new Map<string, number>();

  for (const t of input.threats) {
    severityCounts[t.severity] = (severityCounts[t.severity] ?? 0) + 1;
    dataStateCounts[t.dataState] = (dataStateCounts[t.dataState] ?? 0) + 1;
    categoryMap.set(t.category, (categoryMap.get(t.category) ?? 0) + 1);
  }

  const topCategories = Array.from(categoryMap.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const openIncidents = input.incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status));
  const resolvedIncidentsCount = input.incidents.length - openIncidents.length;
  const p1IncidentsCount = openIncidents.filter((i) => i.priority === 'P1').length;

  const kevVulnerabilities = input.vulnerabilities.filter((v) => v.kevListed);
  const criticalCveCount = input.vulnerabilities.filter((v) => v.severity === 'Critical').length;
  const averageCvss =
    input.vulnerabilities.length > 0
      ? Math.round(
          (input.vulnerabilities.reduce((sum, v) => sum + v.cvssScore, 0) / input.vulnerabilities.length) * 10
        ) / 10
      : 0;

  const maliciousFileCount = input.malwareReports.filter(
    (r) => r.riskLevel === 'Malicious' || r.riskLevel === 'Suspicious'
  ).length;
  const maliciousUrlCount = input.phishingReports.filter((r) => r.classification !== 'Safe').length;
  const suspiciousFlowCount = input.networkFlows.filter((f) => f.suspicious).length;
  const blockedThreatCount = input.threats.filter((t) => t.status === 'Blocked' || t.status === 'Mitigated').length;
  const mitigationRatePct =
    input.threats.length > 0 ? Math.round((blockedThreatCount / input.threats.length) * 100) : 100;

  const postureLabel: ExecutiveSummaryData['postureLabel'] =
    input.healthScore.score >= 85
      ? 'Strong Posture'
      : input.healthScore.score >= 70
        ? 'Guarded Posture'
        : input.healthScore.score >= 55
          ? 'Elevated Risk'
          : 'Critical Exposure';

  const topCatText =
    topCategories.length > 0
      ? topCategories
          .slice(0, 3)
          .map((c) => `${c.category} (${c.count})`)
          .join(', ')
      : 'no active threat clusters';

  const executiveNarrative = `During the ${input.reportingPeriod.toLowerCase()} reporting cycle, XIPHOS assessed ${input.organizationName}'s overall cybersecurity posture at ${input.healthScore.score}/100 (Grade ${input.healthScore.grade} — ${postureLabel}). Across ${input.assets.length} authorized assets, the detection platform tracked ${input.threats.length} security threat events (${severityCounts.Critical} Critical, ${severityCounts.High} High), achieving a ${mitigationRatePct}% automated/analyst block-or-mitigation rate. Primary observed threat vectors include ${topCatText}, alongside ${openIncidents.length} active incident response case(s) and ${kevVulnerabilities.length} CISA Known Exploited Vulnerability (KEV) finding(s).`;

  const keyRiskHighlights: string[] = [
    severityCounts.Critical > 0
      ? `${severityCounts.Critical} Critical-severity threat event(s) require immediate executive visibility and verified host containment.`
      : 'Zero Critical-severity threat detections recorded in the active telemetry window.',
    p1IncidentsCount > 0
      ? `${p1IncidentsCount} Priority-1 (P1) incident(s) remain active in the SOC response queue out of ${openIncidents.length} open case(s).`
      : `${openIncidents.length} non-P1 incident(s) currently tracked; ${resolvedIncidentsCount} case(s) resolved or closed.`,
    kevVulnerabilities.length > 0
      ? `${kevVulnerabilities.length} tracked CVE(s) appear in the federal CISA KEV catalog (average portfolio CVSS ${averageCvss}).`
      : `${input.vulnerabilities.length} CVE record(s) monitored with zero active CISA KEV exposures.`,
    `Inspection telemetry recorded ${maliciousFileCount} flagged static file sample(s), ${maliciousUrlCount} suspicious/malicious URL(s), and ${suspiciousFlowCount} anomalous network flow(s).`,
  ];

  const strategicPriorities: string[] = [
    p1IncidentsCount > 0 || severityCounts.Critical > 0
      ? 'Immediate (0–48h): Complete containment on all Critical threats and P1 incidents, enforce credential rotation, and verify endpoint isolation.'
      : 'Immediate (0–48h): Maintain continuous WebSocket alert triage and validate automated blocking thresholds.',
    kevVulnerabilities.length > 0
      ? `Short-Term (1–7 Days): Deploy emergency vendor patches for ${kevVulnerabilities.map((v) => v.cveId).slice(0, 3).join(', ')} on internet-facing and crown-jewel assets.`
      : 'Short-Term (1–7 Days): Run scheduled NIST NVD and CISA KEV software inventory correlation across all authorized assets.',
    suspiciousFlowCount > 0 || maliciousUrlCount > 0
      ? 'Medium-Term (14–30 Days): Harden outbound egress firewall policies, block lookalike SSO domains, and recalibrate ML anomaly thresholds.'
      : 'Medium-Term (14–30 Days): Conduct purple-team validation against Isolation Forest and Random Forest detection baselines.',
    'Governance (Ongoing): Preserve immutable SOC audit trails and review RBAC administrator privileges quarterly.',
  ];

  return {
    generatedAt,
    reportingPeriod: input.reportingPeriod,
    postureLabel,
    severityCounts,
    dataStateCounts,
    topCategories,
    openIncidents,
    resolvedIncidentsCount,
    p1IncidentsCount,
    kevVulnerabilities,
    criticalCveCount,
    averageCvss,
    maliciousFileCount,
    maliciousUrlCount,
    suspiciousFlowCount,
    blockedThreatCount,
    mitigationRatePct,
    executiveNarrative,
    keyRiskHighlights,
    strategicPriorities,
  };
}

function postureRgb(score: number): [number, number, number] {
  if (score >= 80) return [0, 229, 160];
  if (score >= 60) return [255, 176, 32];
  return [255, 69, 69];
}

function severityRgb(sev: Severity): [number, number, number] {
  if (sev === 'Critical') return [255, 69, 69];
  if (sev === 'High') return [255, 176, 32];
  if (sev === 'Medium') return [0, 180, 220];
  return [0, 200, 140];
}

export function generateExecutiveSummaryPdfDocument(
  input: ExecutiveSummaryInput,
  aiBrief?: ExecutiveAiBrief | null
): { pdf: jsPDF; filename: string; summary: ExecutiveSummaryData } {
  const summary = buildExecutiveSummaryData(input);
  const pdf = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageW = pdf.internal.pageSize.getWidth();
  const pageH = pdf.internal.pageSize.getHeight();
  const margin = 40;
  const contentW = pageW - margin * 2;

  const drawHeader = (isContinuation = false) => {
    const bannerH = isContinuation ? 52 : 98;
    pdf.setFillColor(8, 13, 22);
    pdf.rect(0, 0, pageW, bannerH, 'F');

    // Cyan bottom accent rule
    pdf.setFillColor(0, 212, 255);
    pdf.rect(0, bannerH - 2, pageW, 2, 'F');

    // Geometric XIPHOS shield emblem
    const sx = margin + 10;
    const sy = isContinuation ? 14 : 22;
    pdf.setDrawColor(0, 212, 255);
    pdf.setLineWidth(1.4);
    pdf.setFillColor(16, 24, 39);
    pdf.lines(
      [
        [10, 4],
        [0, 10],
        [-10, 8],
        [-10, -8],
        [0, -10],
        [10, -4],
      ],
      sx,
      sy,
      [1, 1],
      'FD',
      true
    );
    pdf.setDrawColor(0, 229, 160);
    pdf.setLineWidth(1.1);
    pdf.line(sx, sy + 5, sx, sy + 17);
    pdf.line(sx - 4, sy + 11, sx + 4, sy + 11);

    pdf.setTextColor(255, 255, 255);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(isContinuation ? 13 : 19);
    pdf.text('XIPHOS', margin + 28, isContinuation ? 30 : 37);

    if (!isContinuation) {
      pdf.setTextColor(0, 212, 255);
      pdf.setFont('helvetica', 'bold');
      pdf.setFontSize(8.5);
      pdf.text('INTELLIGENCE AGAINST DIGITAL THREATS', margin + 28, 50);

      pdf.setTextColor(241, 245, 249);
      pdf.setFont('helvetica', 'bold');
      pdf.setFontSize(13.5);
      pdf.text('EXECUTIVE CYBERSECURITY SUMMARY REPORT', margin, 78);

      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(8.5);
      pdf.setTextColor(148, 163, 184);
      pdf.text(`Organization: ${input.organizationName}`, pageW - margin, 30, { align: 'right' });
      pdf.text(`Period: ${input.reportingPeriod}`, pageW - margin, 44, { align: 'right' });
      pdf.text(`Prepared by: ${input.generatedBy}`, pageW - margin, 58, { align: 'right' });
      pdf.text(`Generated: ${summary.generatedAt.replace('T', ' ').slice(0, 19)} UTC`, pageW - margin, 72, {
        align: 'right',
      });

      // Classification tag
      pdf.setFillColor(16, 32, 52);
      pdf.setDrawColor(0, 212, 255);
      pdf.setLineWidth(0.6);
      pdf.roundedRect(pageW - margin - 146, 78, 146, 14, 3, 3, 'FD');
      pdf.setTextColor(0, 212, 255);
      pdf.setFont('helvetica', 'bold');
      pdf.setFontSize(7.5);
      pdf.text('CONFIDENTIAL · EXECUTIVE BRIEF', pageW - margin - 73, 87.5, { align: 'center' });
    } else {
      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(8.5);
      pdf.setTextColor(148, 163, 184);
      pdf.text(
        `Executive Security Summary · ${input.organizationName} · ${input.reportingPeriod}`,
        pageW - margin,
        30,
        { align: 'right' }
      );
    }
  };

  let y = 116;
  const ensureSpace = (needed: number) => {
    if (y + needed > pageH - 54) {
      pdf.addPage();
      drawHeader(true);
      y = 72;
    }
  };

  const drawSectionHeading = (title: string, subtitle?: string) => {
    ensureSpace(44);
    pdf.setTextColor(15, 23, 42);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(11.5);
    pdf.text(title, margin, y);
    if (subtitle) {
      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(8.5);
      pdf.setTextColor(100, 116, 139);
      pdf.text(subtitle, pageW - margin, y, { align: 'right' });
    }
    y += 5;
    pdf.setDrawColor(0, 180, 220);
    pdf.setLineWidth(1);
    pdf.line(margin, y, pageW - margin, y);
    y += 14;
  };

  // ==================== PAGE 1 ====================
  drawHeader(false);

  // Executive Posture Banner Card
  const [pR, pG, pB] = postureRgb(input.healthScore.score);
  pdf.setFillColor(248, 250, 252);
  pdf.setDrawColor(203, 213, 225);
  pdf.setLineWidth(0.75);
  pdf.roundedRect(margin, y, contentW, 88, 6, 6, 'FD');

  // Left score block
  pdf.setTextColor(71, 85, 105);
  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(8.5);
  pdf.text('SECURITY HEALTH INDEX', margin + 14, y + 20);

  pdf.setTextColor(pR, pG, pB);
  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(28);
  pdf.text(`${input.healthScore.score}`, margin + 14, y + 52);

  pdf.setTextColor(100, 116, 139);
  pdf.setFont('helvetica', 'normal');
  pdf.setFontSize(11);
  pdf.text(`/ 100  (Grade ${input.healthScore.grade})`, margin + 52, y + 52);

  // Score progress bar
  pdf.setFillColor(226, 232, 240);
  pdf.roundedRect(margin + 14, y + 63, 152, 8, 3, 3, 'F');
  pdf.setFillColor(pR, pG, pB);
  pdf.roundedRect(margin + 14, y + 63, Math.max(8, (152 * input.healthScore.score) / 100), 8, 3, 3, 'F');

  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(8.5);
  pdf.setTextColor(pR, pG, pB);
  pdf.text(summary.postureLabel.toUpperCase(), margin + 14, y + 81);

  // Right 4 KPI cells inside posture card
  const kpiStartX = margin + 188;
  const kpiColW = (contentW - 196) / 4;
  const kpis = [
    { label: 'THREATS DETECTED', value: `${input.threats.length}`, sub: `${summary.severityCounts.Critical} Critical` },
    { label: 'OPEN INCIDENTS', value: `${summary.openIncidents.length}`, sub: `${summary.p1IncidentsCount} Priority-1` },
    { label: 'CISA KEV / CVEs', value: `${summary.kevVulnerabilities.length} / ${input.vulnerabilities.length}`, sub: `Avg CVSS ${summary.averageCvss}` },
    { label: 'MITIGATION RATE', value: `${summary.mitigationRatePct}%`, sub: `${input.assets.length} Assets Tracked` },
  ];

  kpis.forEach((kpi, idx) => {
    const cx = kpiStartX + idx * kpiColW;
    pdf.setDrawColor(226, 232, 240);
    pdf.line(cx - 6, y + 14, cx - 6, y + 74);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(7.2);
    pdf.setTextColor(100, 116, 139);
    pdf.text(kpi.label, cx + 2, y + 26);
    pdf.setFontSize(16);
    pdf.setTextColor(15, 23, 42);
    pdf.text(kpi.value, cx + 2, y + 50);
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(8);
    pdf.setTextColor(71, 85, 105);
    pdf.text(kpi.sub, cx + 2, y + 66);
  });

  y += 106;

  // Section 1: Executive Briefing Narrative
  const briefTitle = aiBrief
    ? '1. Executive Briefing (AI-Synthesized · Grounded Telemetry)'
    : '1. Executive Briefing & Posture Summary';
  drawSectionHeading(
    briefTitle,
    `Provenance: LIVE ${summary.dataStateCounts.LIVE} · ANALYZED ${summary.dataStateCounts.ANALYZED} · DEMO ${summary.dataStateCounts.DEMO}`
  );

  if (aiBrief?.boardHeadline) {
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(10.5);
    pdf.setTextColor(15, 23, 42);
    const headlineLines = pdf.splitTextToSize(aiBrief.boardHeadline, contentW) as string[];
    for (const line of headlineLines) {
      ensureSpace(15);
      pdf.text(line, margin, y);
      y += 14;
    }
    y += 4;
  }

  const narrativeText = aiBrief?.executiveNarrative || summary.executiveNarrative;
  pdf.setFont('helvetica', 'normal');
  pdf.setFontSize(9.5);
  pdf.setTextColor(51, 65, 85);
  const narrativeLines = pdf.splitTextToSize(narrativeText, contentW) as string[];
  for (const line of narrativeLines) {
    ensureSpace(14);
    pdf.text(line, margin, y);
    y += 13.5;
  }
  y += 8;

  // Key Risk Highlights Box
  const highlights = aiBrief?.keyRiskHighlights?.length ? aiBrief.keyRiskHighlights : summary.keyRiskHighlights;
  const wrappedHighlights = highlights.map((h) => pdf.splitTextToSize(`•  ${h}`, contentW - 24) as string[]);
  const boxLines = wrappedHighlights.reduce((sum, arr) => sum + arr.length, 0);
  const boxH = 26 + boxLines * 13 + highlights.length * 3;
  ensureSpace(boxH + 12);

  pdf.setFillColor(241, 245, 249);
  pdf.setDrawColor(203, 213, 225);
  pdf.roundedRect(margin, y, contentW, boxH, 5, 5, 'FD');
  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(8.5);
  pdf.setTextColor(15, 23, 42);
  pdf.text('KEY EXECUTIVE RISK HIGHLIGHTS', margin + 12, y + 16);

  let hy = y + 31;
  pdf.setFont('helvetica', 'normal');
  pdf.setFontSize(9);
  pdf.setTextColor(51, 65, 85);
  for (const lines of wrappedHighlights) {
    for (const l of lines) {
      pdf.text(l, margin + 12, hy);
      hy += 13;
    }
    hy += 3;
  }
  y += boxH + 16;

  // Section 2: Visual Threat Telemetry Breakdown (2 side-by-side vector charts)
  drawSectionHeading('2. Threat Landscape & Vector Distribution');
  ensureSpace(118);

  const halfW = (contentW - 16) / 2;
  const chartY = y;

  // Left card: Severity distribution bars
  pdf.setFillColor(248, 250, 252);
  pdf.setDrawColor(226, 232, 240);
  pdf.roundedRect(margin, chartY, halfW, 108, 5, 5, 'FD');
  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(8.5);
  pdf.setTextColor(15, 23, 42);
  pdf.text('THREATS BY SEVERITY TIER', margin + 12, chartY + 18);

  const maxSev = Math.max(1, ...Object.values(summary.severityCounts));
  const sevOrder: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
  sevOrder.forEach((sev, idx) => {
    const rowY = chartY + 34 + idx * 18;
    const count = summary.severityCounts[sev];
    const [r, g, b] = severityRgb(sev);
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(8.5);
    pdf.setTextColor(51, 65, 85);
    pdf.text(sev, margin + 12, rowY + 8);

    const barX = margin + 62;
    const maxBarW = halfW - 102;
    pdf.setFillColor(226, 232, 240);
    pdf.roundedRect(barX, rowY, maxBarW, 9, 2, 2, 'F');
    if (count > 0) {
      pdf.setFillColor(r, g, b);
      pdf.roundedRect(barX, rowY, Math.max(6, (maxBarW * count) / maxSev), 9, 2, 2, 'F');
    }

    pdf.setFont('helvetica', 'bold');
    pdf.setTextColor(15, 23, 42);
    pdf.text(`${count}`, margin + halfW - 14, rowY + 8, { align: 'right' });
  });

  // Right card: Top attack vectors
  const rightX = margin + halfW + 16;
  pdf.setFillColor(248, 250, 252);
  pdf.setDrawColor(226, 232, 240);
  pdf.roundedRect(rightX, chartY, halfW, 108, 5, 5, 'FD');
  pdf.setFont('helvetica', 'bold');
  pdf.setFontSize(8.5);
  pdf.setTextColor(15, 23, 42);
  pdf.text('TOP DETECTED THREAT CATEGORIES', rightX + 12, chartY + 18);

  const cats = summary.topCategories.slice(0, 4);
  const maxCat = Math.max(1, ...cats.map((c) => c.count));
  if (cats.length === 0) {
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(8.5);
    pdf.setTextColor(100, 116, 139);
    pdf.text('No threat detections recorded in period.', rightX + 12, chartY + 46);
  } else {
    cats.forEach((cat, idx) => {
      const rowY = chartY + 34 + idx * 18;
      const shortCat = cat.category.length > 17 ? `${cat.category.slice(0, 16)}…` : cat.category;
      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(8);
      pdf.setTextColor(51, 65, 85);
      pdf.text(shortCat, rightX + 12, rowY + 8);

      const barX = rightX + 96;
      const maxBarW = halfW - 134;
      pdf.setFillColor(226, 232, 240);
      pdf.roundedRect(barX, rowY, maxBarW, 9, 2, 2, 'F');
      pdf.setFillColor(0, 180, 220);
      pdf.roundedRect(barX, rowY, Math.max(6, (maxBarW * cat.count) / maxCat), 9, 2, 2, 'F');

      pdf.setFont('helvetica', 'bold');
      pdf.setTextColor(15, 23, 42);
      pdf.text(`${cat.count}`, rightX + halfW - 14, rowY + 8, { align: 'right' });
    });
  }

  y = chartY + 126;

  // Section 3: Security Health Factor Breakdown
  drawSectionHeading('3. Security Health Score Factors');
  for (const factor of input.healthScore.factors) {
    ensureSpace(26);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(9);
    pdf.setTextColor(15, 23, 42);
    pdf.text(`${factor.label} (${factor.status})`, margin, y);
    pdf.setTextColor(factor.impact === 0 ? 0 : factor.status === 'Critical' ? 220 : 202, factor.impact === 0 ? 165 : factor.status === 'Critical' ? 38 : 138, factor.impact === 0 ? 115 : factor.status === 'Critical' ? 38 : 4);
    pdf.text(factor.impact === 0 ? '0 pts' : `${factor.impact} pts`, pageW - margin, y, { align: 'right' });
    y += 12;
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(8.5);
    pdf.setTextColor(71, 85, 105);
    const detailLines = pdf.splitTextToSize(factor.detail, contentW) as string[];
    for (const dl of detailLines) {
      pdf.text(dl, margin, y);
      y += 12;
    }
    y += 4;
  }

  // ==================== PAGE 2+ DETAILS ====================
  // Section 4: Priority Threats & Incidents Table
  drawSectionHeading('4. Priority Detections & Active Incident Response');
  const topThreats = input.threats.slice(0, 6);
  if (topThreats.length > 0) {
    ensureSpace(34);
    pdf.setFillColor(15, 23, 42);
    pdf.rect(margin, y - 10, contentW, 18, 'F');
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(8);
    pdf.setTextColor(255, 255, 255);
    pdf.text('SEV / STATE', margin + 6, y + 2);
    pdf.text('THREAT DETECTION', margin + 88, y + 2);
    pdf.text('TARGET ASSET', margin + 332, y + 2);
    pdf.text('STATUS', pageW - margin - 6, y + 2, { align: 'right' });
    y += 16;

    topThreats.forEach((t, idx) => {
      ensureSpace(22);
      if (idx % 2 === 1) {
        pdf.setFillColor(248, 250, 252);
        pdf.rect(margin, y - 10, contentW, 18, 'F');
      }
      const [sr, sg, sb] = severityRgb(t.severity);
      pdf.setFont('helvetica', 'bold');
      pdf.setFontSize(8);
      pdf.setTextColor(sr, sg, sb);
      pdf.text(`${t.severity} · ${t.dataState}`, margin + 6, y + 2);

      pdf.setFont('helvetica', 'normal');
      pdf.setTextColor(15, 23, 42);
      const shortTitle = t.title.length > 46 ? `${t.title.slice(0, 45)}…` : t.title;
      pdf.text(shortTitle, margin + 88, y + 2);

      pdf.setTextColor(71, 85, 105);
      const shortTarget = t.targetAsset.length > 22 ? `${t.targetAsset.slice(0, 21)}…` : t.targetAsset;
      pdf.text(shortTarget, margin + 332, y + 2);

      pdf.setTextColor(15, 23, 42);
      pdf.text(t.status, pageW - margin - 6, y + 2, { align: 'right' });
      y += 18;
    });
    y += 8;
  }

  if (summary.openIncidents.length > 0) {
    ensureSpace(24);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(9);
    pdf.setTextColor(15, 23, 42);
    pdf.text(`Active Incidents Requiring Governance (${summary.openIncidents.length})`, margin, y);
    y += 14;
    for (const inc of summary.openIncidents.slice(0, 5)) {
      ensureSpace(20);
      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(8.5);
      pdf.setTextColor(51, 65, 85);
      const line = `[${inc.priority} · ${inc.status}] ${inc.title} — Assignee: ${inc.assignee} (${inc.dataState})`;
      const wrapped = pdf.splitTextToSize(line, contentW) as string[];
      for (const w of wrapped) {
        pdf.text(w, margin + 6, y);
        y += 12;
      }
      y += 2;
    }
    y += 6;
  }

  // Section 5: Inspection & Vulnerability Posture
  drawSectionHeading('5. Vulnerability, Malware, Phishing & Network Telemetry');
  const surfaceLines = [
    `Vulnerability Exposure: ${input.vulnerabilities.length} tracked CVEs (${summary.criticalCveCount} Critical, ${summary.kevVulnerabilities.length} listed in CISA KEV, average CVSS ${summary.averageCvss}).`,
    `Static File / Malware Analysis: ${input.malwareReports.length} file scan(s) completed passively in memory (${summary.maliciousFileCount} flagged Malicious/Suspicious).`,
    `Phishing URL Intelligence: ${input.phishingReports.length} URL inspection(s) completed (${summary.maliciousUrlCount} flagged Malicious/Suspicious).`,
    `Network Flow Monitoring: ${input.networkFlows.length} parsed flow record(s) (${summary.suspiciousFlowCount} anomalous flows flagged for C2/exfiltration).`,
  ];
  pdf.setFont('helvetica', 'normal');
  pdf.setFontSize(9);
  pdf.setTextColor(51, 65, 85);
  for (const sLine of surfaceLines) {
    const wrapped = pdf.splitTextToSize(`•  ${sLine}`, contentW) as string[];
    for (const w of wrapped) {
      ensureSpace(14);
      pdf.text(w, margin, y);
      y += 13;
    }
    y += 2;
  }
  y += 8;

  // Section 6: Strategic Remediation Roadmap
  drawSectionHeading('6. Prioritized Executive Action Plan & Remediation Roadmap');
  const priorities = aiBrief?.strategicPriorities?.length
    ? aiBrief.strategicPriorities
    : summary.strategicPriorities;
  priorities.forEach((step, idx) => {
    const wrapped = pdf.splitTextToSize(`${idx + 1}. ${step}`, contentW) as string[];
    ensureSpace(wrapped.length * 13 + 6);
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(9.2);
    pdf.setTextColor(15, 23, 42);
    for (const w of wrapped) {
      pdf.text(w, margin, y);
      y += 13.5;
    }
    y += 4;
  });

  if (aiBrief?.outlookStatement) {
    ensureSpace(36);
    y += 6;
    pdf.setFillColor(240, 249, 255);
    pdf.setDrawColor(125, 211, 252);
    const outlookLines = pdf.splitTextToSize(`Executive Outlook: ${aiBrief.outlookStatement}`, contentW - 20) as string[];
    const oH = 18 + outlookLines.length * 13;
    pdf.roundedRect(margin, y, contentW, oH, 4, 4, 'FD');
    pdf.setFont('helvetica', 'italic');
    pdf.setFontSize(8.8);
    pdf.setTextColor(12, 74, 110);
    let oy = y + 15;
    for (const l of outlookLines) {
      pdf.text(l, margin + 10, oy);
      oy += 13;
    }
    y += oH + 10;
  }

  // Page Footers on every page
  const totalPages = pdf.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    pdf.setPage(p);
    pdf.setDrawColor(226, 232, 240);
    pdf.setLineWidth(0.6);
    pdf.line(margin, pageH - 34, pageW - margin, pageH - 34);
    pdf.setFont('helvetica', 'normal');
    pdf.setFontSize(7.5);
    pdf.setTextColor(100, 116, 139);
    pdf.text(
      `XIPHOS — Intelligence Against Digital Threats · Confidential Executive Summary · ${input.organizationName}`,
      margin,
      pageH - 20
    );
    pdf.text(`Page ${p} of ${totalPages}`, pageW - margin, pageH - 20, { align: 'right' });
  }

  const periodSlug = input.reportingPeriod.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const datePart = summary.generatedAt.slice(0, 10);
  const filename = `xiphos-executive-summary-${periodSlug}-${datePart}.pdf`;

  return { pdf, filename, summary };
}

export function createExecutiveSummaryPdfBytes(
  input: ExecutiveSummaryInput,
  aiBrief?: ExecutiveAiBrief | null
): { bytes: Uint8Array; filename: string; pageCount: number; summary: ExecutiveSummaryData } {
  const { pdf, filename, summary } = generateExecutiveSummaryPdfDocument(input, aiBrief);
  const arrayBuffer = pdf.output('arraybuffer');
  return {
    bytes: new Uint8Array(arrayBuffer),
    filename,
    pageCount: pdf.getNumberOfPages(),
    summary,
  };
}

export function exportExecutiveSummaryPdf(
  input: ExecutiveSummaryInput,
  aiBrief?: ExecutiveAiBrief | null
): { filename: string; pageCount: number; summary: ExecutiveSummaryData } {
  const { pdf, filename, summary } = generateExecutiveSummaryPdfDocument(input, aiBrief);
  pdf.save(filename);
  return { filename, pageCount: pdf.getNumberOfPages(), summary };
}
