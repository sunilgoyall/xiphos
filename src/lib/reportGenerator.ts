import { jsPDF } from 'jspdf';
import { Document, HeadingLevel, Packer, Paragraph, TextRun } from 'docx';
import type {
  AuthorizedAsset,
  HealthScoreBreakdown,
  MalwareReport,
  NetworkFlow,
  PhishingReport,
  SecurityIncident,
  ThreatEvent,
  VulnerabilityRecord,
} from '../types/xiphos';

export type ReportType =
  | 'Security Assessment Report'
  | 'Threat Detection Report'
  | 'Malware Analysis Report'
  | 'Phishing Analysis Report'
  | 'Vulnerability Assessment Report'
  | 'Network Traffic Analysis Report'
  | 'Incident Response Report'
  | 'Daily Security Summary';

export type ReportFormat = 'PDF' | 'DOCX' | 'CSV' | 'JSON';

export interface ReportPayload {
  reportType: ReportType;
  organizationName: string;
  generatedBy: string;
  healthScore: HealthScoreBreakdown;
  threats: ThreatEvent[];
  incidents: SecurityIncident[];
  vulnerabilities: VulnerabilityRecord[];
  assets: AuthorizedAsset[];
  malwareReports: MalwareReport[];
  phishingReports: PhishingReport[];
  networkFlows: NetworkFlow[];
}

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function buildReportSummary(p: ReportPayload) {
  const timestamp = new Date().toISOString();
  const criticalThreats = p.threats.filter((t) => t.severity === 'Critical').length;
  const openIncidents = p.incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length;
  const suspiciousFlows = p.networkFlows.filter((f) => f.suspicious).length;

  const executiveSummary = `XIPHOS automated ${p.reportType} for ${p.organizationName}. Current Security Health Score is ${p.healthScore.score}/100 (Grade ${p.healthScore.grade}). Platform tracks ${p.threats.length} threat events (${criticalThreats} critical), ${openIncidents} open security incidents, ${p.vulnerabilities.length} tracked CVEs, and ${p.assets.length} authorized assets.`;

  const recommendations = [
    criticalThreats > 0
      ? `Prioritize containment of ${criticalThreats} critical threat event(s) and rotate exposed credentials.`
      : 'Maintain continuous behavioral baselining and scheduled ML threshold reviews.',
    openIncidents > 0
      ? `Drive ${openIncidents} active incident(s) through formal triage, containment, and post-incident review.`
      : 'Conduct quarterly incident response tabletop exercises.',
    p.vulnerabilities.some((v) => v.kevListed)
      ? 'Patch CISA Known Exploited Vulnerabilities (KEV) on priority internet-facing and critical assets within 24–72 hours.'
      : 'Continue automated weekly NVD/KEV correlation against software inventory.',
    suspiciousFlows > 0
      ? `Investigate ${suspiciousFlows} flagged network flow(s) and enforce egress firewall controls on non-standard ports.`
      : 'Enforce zero-trust microsegmentation across server and workstation VLANs.',
  ];

  return { timestamp, criticalThreats, openIncidents, suspiciousFlows, executiveSummary, recommendations };
}

export async function exportSecurityReport(payload: ReportPayload, format: ReportFormat): Promise<string> {
  const meta = buildReportSummary(payload);
  const slug = payload.reportType.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const datePart = meta.timestamp.slice(0, 10);

  if (format === 'JSON') {
    const jsonObj = {
      brand: 'XIPHOS — Intelligence Against Digital Threats',
      reportType: payload.reportType,
      organization: payload.organizationName,
      generatedBy: payload.generatedBy,
      generatedAt: meta.timestamp,
      executiveSummary: meta.executiveSummary,
      securityHealthScore: payload.healthScore,
      statistics: {
        totalThreats: payload.threats.length,
        criticalThreats: meta.criticalThreats,
        openIncidents: meta.openIncidents,
        vulnerabilities: payload.vulnerabilities.length,
        authorizedAssets: payload.assets.length,
        malwareReports: payload.malwareReports.length,
        phishingReports: payload.phishingReports.length,
        suspiciousNetworkFlows: meta.suspiciousFlows,
      },
      evidence: {
        threats: payload.threats.slice(0, 25),
        incidents: payload.incidents.slice(0, 20),
        vulnerabilities: payload.vulnerabilities.slice(0, 20),
        malwareReports: payload.malwareReports.slice(0, 10),
        phishingReports: payload.phishingReports.slice(0, 10),
      },
      recommendedRemediation: meta.recommendations,
    };
    const filename = `xiphos-${slug}-${datePart}.json`;
    const blob = new Blob([JSON.stringify(jsonObj, null, 2)], { type: 'application/json;charset=utf-8' });
    triggerDownload(blob, filename);
    return filename;
  }

  if (format === 'CSV') {
    const escape = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows: string[] = [
      ['RecordType', 'ID', 'Title/Indicator', 'Category', 'Severity/Risk', 'Status', 'DataState', 'Timestamp', 'Details'].join(','),
    ];
    for (const t of payload.threats) {
      rows.push(
        ['Threat', t.id, t.title, t.category, t.severity, t.status, t.dataState, t.timestamp, `${t.sourceIp} -> ${t.targetAsset}: ${t.evidenceSummary}`]
          .map(escape)
          .join(',')
      );
    }
    for (const inc of payload.incidents) {
      rows.push(
        ['Incident', inc.id, inc.title, inc.priority, inc.severity, inc.status, inc.dataState, inc.updatedAt, inc.description]
          .map(escape)
          .join(',')
      );
    }
    for (const v of payload.vulnerabilities) {
      rows.push(
        ['Vulnerability', v.cveId, v.affectedSoftware, v.source, `${v.severity} (${v.cvssScore})`, v.kevListed ? 'CISA KEV' : 'Tracked', v.dataState, v.publishedDate, v.description]
          .map(escape)
          .join(',')
      );
    }
    const filename = `xiphos-${slug}-${datePart}.csv`;
    const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8' });
    triggerDownload(blob, filename);
    return filename;
  }

  if (format === 'PDF') {
    const pdf = new jsPDF({ unit: 'pt', format: 'a4' });
    const pageW = pdf.internal.pageSize.getWidth();
    let y = 48;

    // Header banner
    pdf.setFillColor(8, 13, 22);
    pdf.rect(0, 0, pageW, 88, 'F');
    pdf.setTextColor(0, 212, 255);
    pdf.setFont('helvetica', 'bold');
    pdf.setFontSize(20);
    pdf.text('XIPHOS', 40, 38);
    pdf.setTextColor(226, 232, 240);
    pdf.setFontSize(10);
    pdf.setFont('helvetica', 'normal');
    pdf.text('INTELLIGENCE AGAINST DIGITAL THREATS', 40, 54);
    pdf.setFontSize(12);
    pdf.setFont('helvetica', 'bold');
    pdf.text(payload.reportType, 40, 74);

    pdf.setFontSize(9);
    pdf.setFont('helvetica', 'normal');
    pdf.setTextColor(148, 163, 184);
    pdf.text(`Generated: ${meta.timestamp}`, pageW - 40, 38, { align: 'right' });
    pdf.text(`Organization: ${payload.organizationName}`, pageW - 40, 54, { align: 'right' });
    pdf.text(`Analyst: ${payload.generatedBy}`, pageW - 40, 70, { align: 'right' });

    y = 114;
    const writeSection = (heading: string, lines: string[]) => {
      if (y > 740) {
        pdf.addPage();
        y = 48;
      }
      pdf.setTextColor(15, 23, 42);
      pdf.setFont('helvetica', 'bold');
      pdf.setFontSize(12);
      pdf.text(heading, 40, y);
      y += 6;
      pdf.setDrawColor(0, 180, 220);
      pdf.line(40, y, pageW - 40, y);
      y += 16;

      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(9.5);
      pdf.setTextColor(51, 65, 85);
      for (const line of lines) {
        const wrapped = pdf.splitTextToSize(line, pageW - 80) as string[];
        for (const w of wrapped) {
          if (y > 780) {
            pdf.addPage();
            y = 48;
          }
          pdf.text(w, 40, y);
          y += 14;
        }
        y += 2;
      }
      y += 10;
    };

    writeSection('1. Executive Summary & Risk Assessment', [
      meta.executiveSummary,
      `Security Health Score: ${payload.healthScore.score}/100 (Grade ${payload.healthScore.grade})`,
      ...payload.healthScore.factors.map((f) => `- ${f.label}: ${f.impact} pts (${f.status}) — ${f.detail}`),
    ]);

    writeSection('2. Detection Statistics & Classification', [
      `Total Security Threat Events: ${payload.threats.length} (Critical: ${meta.criticalThreats})`,
      `Active Security Incidents: ${meta.openIncidents} of ${payload.incidents.length} total`,
      `Tracked Vulnerabilities (CVE): ${payload.vulnerabilities.length}`,
      `Malware Static Reports: ${payload.malwareReports.length} | Phishing URL Reports: ${payload.phishingReports.length}`,
      `Suspicious Network Flows: ${meta.suspiciousFlows} of ${payload.networkFlows.length}`,
    ]);

    writeSection(
      '3. Supporting Evidence (Top Detections & Incidents)',
      [
        ...payload.threats.slice(0, 8).map(
          (t) => `[${t.severity}][${t.dataState}] ${t.title} | ${t.category} | Src: ${t.sourceIp} -> ${t.targetAsset} | Status: ${t.status}`
        ),
        ...payload.incidents.slice(0, 6).map(
          (inc) => `[Incident ${inc.priority}/${inc.status}] ${inc.title} (Assignee: ${inc.assignee})`
        ),
      ]
    );

    writeSection(
      '4. Recommended Defensive Remediation',
      meta.recommendations.map((r, i) => `${i + 1}. ${r}`)
    );

    const filename = `xiphos-${slug}-${datePart}.pdf`;
    pdf.save(filename);
    return filename;
  }

  // DOCX valid OpenXML generation
  const doc = new Document({
    creator: 'XIPHOS Security Platform',
    title: payload.reportType,
    description: 'Automated Cybersecurity Report generated by XIPHOS',
    sections: [
      {
        children: [
          new Paragraph({
            text: `XIPHOS — ${payload.reportType}`,
            heading: HeadingLevel.TITLE,
          }),
          new Paragraph({
            children: [
              new TextRun({ text: 'Intelligence Against Digital Threats', italics: true }),
            ],
          }),
          new Paragraph({
            text: `Organization: ${payload.organizationName} | Generated By: ${payload.generatedBy} | Timestamp: ${meta.timestamp}`,
          }),
          new Paragraph({ text: 'Executive Summary', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: meta.executiveSummary }),
          new Paragraph({ text: 'Security Health & Risk Assessment', heading: HeadingLevel.HEADING_1 }),
          ...payload.healthScore.factors.map(
            (f) =>
              new Paragraph({
                text: `${f.label} (${f.status}, ${f.impact} pts): ${f.detail}`,
                bullet: { level: 0 },
              })
          ),
          new Paragraph({ text: 'Threat Classification & Supporting Evidence', heading: HeadingLevel.HEADING_1 }),
          ...payload.threats.slice(0, 12).map(
            (t) =>
              new Paragraph({
                text: `[${t.severity} | ${t.dataState}] ${t.title} (${t.category}) — Source: ${t.sourceIp}, Target: ${t.targetAsset}, Status: ${t.status}. Evidence: ${t.evidenceSummary}`,
                bullet: { level: 0 },
              })
          ),
          new Paragraph({ text: 'Active Incidents', heading: HeadingLevel.HEADING_1 }),
          ...payload.incidents.slice(0, 10).map(
            (i) =>
              new Paragraph({
                text: `[${i.priority} | ${i.status}] ${i.title} — Assignee: ${i.assignee}. ${i.description}`,
                bullet: { level: 0 },
              })
          ),
          new Paragraph({ text: 'Recommended Remediation', heading: HeadingLevel.HEADING_1 }),
          ...meta.recommendations.map(
            (r) =>
              new Paragraph({
                text: r,
                bullet: { level: 0 },
              })
          ),
        ],
      },
    ],
  });

  const blob = await Packer.toBlob(doc);
  const filename = `xiphos-${slug}-${datePart}.docx`;
  triggerDownload(blob, filename);
  return filename;
}
