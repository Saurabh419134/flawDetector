import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { ScanResult, RuleBase } from '../types/scanner';

export function generatePdfReport(scanResult: ScanResult, ruleBase: RuleBase, fileName = 'STQC_Banned_Function_Scan_Report.pdf') {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();

  // Primary Theme Colors (Deep Slate, STQC Navy, Accent Blue)
  const primaryColor = [15, 23, 42]; // #0f172a
  const accentColor = [2, 132, 199]; // #0284c7

  // Helper Header & Footer
  const addHeaderFooter = (pageNumber: number, totalPages: number) => {
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text('STQC STATIC CODE ANALYSIS AUDIT REPORT | CONFIDENTIAL', 15, 10);
    doc.text(`DOC-ID: STQC-BFS-2026-V1`, pageWidth - 60, 10);

    doc.setDrawColor(226, 232, 240);
    doc.line(15, 13, pageWidth - 15, 13);

    // Footer
    doc.line(15, pageHeight - 13, pageWidth - 15, pageHeight - 13);
    doc.text(`Generated: ${new Date(scanResult.metadata.timestamp).toUTCString()}`, 15, pageHeight - 8);
    doc.text(`Page ${pageNumber} of ${totalPages}`, pageWidth - 35, pageHeight - 8);
  };

  // ==========================================
  // PAGE 1: Cover Sheet & Audit Sign-Off
  // ==========================================
  doc.setFillColor(primaryColor[0], primaryColor[1], primaryColor[2]);
  doc.rect(0, 0, pageWidth, 42, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(18);
  doc.setFont('helvetica', 'bold');
  doc.text('STQC STATIC SECURITY AUDIT REPORT', 15, 20);

  doc.setFontSize(10);
  doc.setFont('helvetica', 'normal');
  doc.text('C/C++ Banned Function & Unsafe Memory Analysis | ISO/IEC TS 17960 Compliant', 15, 28);
  doc.text(`Tool: Banned Function Scanner v${scanResult.metadata.toolVersion} | Rule-Base: v${scanResult.metadata.ruleBaseVersion}`, 15, 35);

  let currentY = 52;

  // Metadata Box
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(12);
  doc.setFont('helvetica', 'bold');
  doc.text('1. Scan Metadata & Execution Environment', 15, currentY);
  currentY += 6;

  autoTable(doc, {
    startY: currentY,
    margin: { left: 15, right: 15 },
    theme: 'grid',
    headStyles: { fillColor: [241, 245, 249], textColor: [15, 23, 42], fontStyle: 'bold' },
    styles: { fontSize: 8.5, cellPadding: 3 },
    body: [
      ['Source Directory', scanResult.metadata.sourceDirectory || 'Target Workspace'],
      ['Scan Timestamp (UTC)', scanResult.metadata.timestamp],
      ['Engine Mode', scanResult.metadata.engineMode.toUpperCase()],
      ['Strict Mode (--strict)', scanResult.metadata.strictMode ? 'Enabled (Includes strlen/wcslen)' : 'Disabled (Standard Audit)'],
      ['Total Source Files', scanResult.metadata.totalFilesScanned.toString()],
      ['Total Lines of Code', scanResult.metadata.totalLinesOfCode.toString()],
      ['Total Findings', scanResult.summary.totalFindings.toString()],
      ['CI/CD Gate Status', scanResult.summary.exitCode === 0 ? 'PASSED (Exit 0)' : 'FAILED (Exit 1 - Findings Exceed Threshold)'],
    ],
  });

  // Severity Counters
  // @ts-ignore
  currentY = (doc as any).lastAutoTable.finalY + 10;
  doc.setFontSize(12);
  doc.setFont('helvetica', 'bold');
  doc.text('2. Severity Distribution Breakdown', 15, currentY);
  currentY += 6;

  autoTable(doc, {
    startY: currentY,
    margin: { left: 15, right: 15 },
    theme: 'striped',
    head: [['Severity Level', 'Classification', 'Findings Count', 'STQC Risk Level']],
    body: [
      ['Level 5', 'Critical (Command Injection / Format Strings)', scanResult.summary.bySeverity[5] || 0, 'Immediate Remediation Required'],
      ['Level 4', 'High (Buffer Overflows / TOCTOU Files)', scanResult.summary.bySeverity[4] || 0, 'Release Blocking'],
      ['Level 3', 'Medium (Silent Conversion / Weak PRNG / Alloc)', scanResult.summary.bySeverity[3] || 0, 'High Priority Fix'],
      ['Level 2', 'Low (Strict Mode Unbounded Reads)', scanResult.summary.bySeverity[2] || 0, 'Advisory'],
      ['Level 1', 'Informational', scanResult.summary.bySeverity[1] || 0, 'Informational'],
    ],
    styles: { fontSize: 8.5, cellPadding: 2.5 },
  });

  // Reviewer Sign-Off Box
  // @ts-ignore
  currentY = (doc as any).lastAutoTable.finalY + 12;
  doc.setFontSize(12);
  doc.setFont('helvetica', 'bold');
  doc.text('3. STQC Auditor & Reviewer Attestation', 15, currentY);
  currentY += 6;

  autoTable(doc, {
    startY: currentY,
    margin: { left: 15, right: 15 },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 5 },
    body: [
      ['Lead Security Auditor', '___________________________', 'Date', '____ / ____ / 2026'],
      ['STQC Certifying Officer', '___________________________', 'Audit Reference', 'STQC-CERT-VVDN-2026'],
      ['Final Certification Decision', scanResult.summary.exitCode === 0 ? '[X] APPROVED / COMPLIANT' : '[X] NON-COMPLIANT (Remediation Needed)', 'Seal', '[ STQC OFFICIAL SEAL ]'],
    ],
  });

  // ==========================================
  // PAGE 2: Detailed Findings Table
  // ==========================================
  doc.addPage();
  currentY = 20;

  doc.setFontSize(14);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(primaryColor[0], primaryColor[1], primaryColor[2]);
  doc.text('4. Comprehensive Findings Register', 15, currentY);
  currentY += 6;

  const findingsBody = scanResult.findings.map((f) => [
    `${f.filePath}\nLine ${f.line}:${f.column}`,
    f.functionName,
    f.cwe,
    `Lvl ${f.severity}`,
    `${f.warning}\n\nRemediation: ${f.suggestion}`,
    f.fingerprint.substring(0, 12) + '...',
  ]);

  autoTable(doc, {
    startY: currentY,
    margin: { left: 15, right: 15 },
    theme: 'grid',
    head: [['File & Location', 'Function', 'CWE', 'Sev', 'Warning & Suggested Fix', 'Fingerprint']],
    headStyles: { fillColor: primaryColor as any, textColor: [255, 255, 255], fontStyle: 'bold' },
    styles: { fontSize: 7.5, cellPadding: 2.5, overflow: 'linebreak' },
    columnStyles: {
      0: { cellWidth: 35 },
      1: { cellWidth: 20, fontStyle: 'bold' },
      2: { cellWidth: 20 },
      3: { cellWidth: 15 },
      4: { cellWidth: 70 },
      5: { cellWidth: 20 },
    },
    body: findingsBody.length > 0 ? findingsBody : [['No banned function violations detected.', '-', '-', '-', '-', '-']],
  });

  // ==========================================
  // PAGE 3: Safer Alternatives Appendix
  // ==========================================
  doc.addPage();
  currentY = 20;

  doc.setFontSize(14);
  doc.setFont('helvetica', 'bold');
  doc.text('5. Appendix: Safer Alternative Remediation Catalog', 15, currentY);
  currentY += 6;

  const altBody: any[] = [];
  for (const rule of ruleBase.rules) {
    for (const alt of rule.safer_alternatives) {
      altBody.push([
        rule.id,
        rule.functions.join(', '),
        alt.name,
        `Unsafe:\n${alt.unsafeCodeSnippet || 'N/A'}\n\nSafe:\n${alt.safeCodeSnippet || 'N/A'}`,
      ]);
    }
  }

  autoTable(doc, {
    startY: currentY,
    margin: { left: 15, right: 15 },
    theme: 'grid',
    head: [['Rule ID', 'Banned Functions', 'Safer Alternative', 'Code Remediation Example']],
    headStyles: { fillColor: accentColor as any, textColor: [255, 255, 255], fontStyle: 'bold' },
    styles: { fontSize: 7.5, cellPadding: 2.5 },
    columnStyles: {
      0: { cellWidth: 25 },
      1: { cellWidth: 35 },
      2: { cellWidth: 40, fontStyle: 'bold' },
      3: { cellWidth: 80 },
    },
    body: altBody,
  });

  // Add Header and Footer to all pages
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    addHeaderFooter(i, totalPages);
  }

  doc.save(fileName);
}
