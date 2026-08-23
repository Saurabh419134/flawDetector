import * as XLSX from 'xlsx';
import { saveAs } from 'file-saver';
import { ScanResult, RuleBase } from '../types/scanner';

/**
 * Neutralize Excel Formula Injection (CWE-1236)
 * Prefixes cells starting with '=', '+', '-', '@' with a single apostrophe
 */
export function sanitizeExcelValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (str.length > 0 && (str.startsWith('=') || str.startsWith('+') || str.startsWith('-') || str.startsWith('@'))) {
    return "'" + str;
  }
  return str;
}

export function generateExcelReport(scanResult: ScanResult, ruleBase: RuleBase, fileName = 'STQC_Banned_Function_Scan_Report.xlsx') {
  const wb = XLSX.utils.book_new();

  // ==========================================
  // SHEET 1: Summary
  // ==========================================
  const summaryRows = [
    ['STQC STATIC APPLICATION SECURITY TESTING (SAST) AUDIT REPORT'],
    ['Standard Alignment', 'STQC / CERT C / ISO-IEC TS 17960'],
    ['Tool Name', 'Banned Function Scanner Utility'],
    ['Tool Version', sanitizeExcelValue(scanResult.metadata.toolVersion)],
    ['Rule Base Version', sanitizeExcelValue(scanResult.metadata.ruleBaseVersion)],
    ['Scan Timestamp (UTC)', sanitizeExcelValue(scanResult.metadata.timestamp)],
    ['Source Directory', sanitizeExcelValue(scanResult.metadata.sourceDirectory)],
    ['Git Commit Hash', sanitizeExcelValue(scanResult.metadata.gitCommitHash || 'N/A')],
    ['Engine Mode', sanitizeExcelValue(scanResult.metadata.engineMode)],
    ['Strict Mode Enabled', scanResult.metadata.strictMode ? 'YES' : 'NO'],
    ['Total Files Scanned', scanResult.metadata.totalFilesScanned],
    ['Total Lines of Code', scanResult.metadata.totalLinesOfCode],
    ['Total Findings Identified', scanResult.summary.totalFindings],
    ['CI/CD Exit Code', scanResult.summary.exitCode],
    [],
    ['SEVERITY BREAKDOWN', 'FINDINGS COUNT'],
    ['Severity 5 (Critical - Remote Code Execution / Format Strings)', scanResult.summary.bySeverity[5] || 0],
    ['Severity 4 (High - Buffer Overflow / TOCTOU Files)', scanResult.summary.bySeverity[4] || 0],
    ['Severity 3 (Medium - Unchecked Memory / Silent Input Conversion)', scanResult.summary.bySeverity[3] || 0],
    ['Severity 2 (Low - Strict Unbounded Reads / Deprecated)', scanResult.summary.bySeverity[2] || 0],
    ['Severity 1 (Informational)', scanResult.summary.bySeverity[1] || 0],
    [],
    ['FINDINGS BY CWE', 'COUNT'],
  ];

  for (const [cwe, count] of Object.entries(scanResult.summary.byCwe)) {
    summaryRows.push([cwe, count]);
  }

  summaryRows.push([]);
  summaryRows.push(['TOP 10 OFFENDING SOURCE FILES', 'VIOLATIONS COUNT']);
  for (const item of scanResult.summary.topOffendingFiles) {
    summaryRows.push([sanitizeExcelValue(item.file), item.count]);
  }

  const wsSummary = XLSX.utils.aoa_to_sheet(summaryRows);
  XLSX.utils.book_append_sheet(wb, wsSummary, 'Summary');

  // ==========================================
  // SHEET 2: Detailed Findings
  // ==========================================
  const findingsHeaders = [
    'File',
    'Line',
    'Column',
    'Banned Function',
    'CWE ID',
    'Severity',
    'Warning / Vulnerability Description',
    'Remediation Suggestion',
    'Deterministic Fingerprint (SHA-256)',
    'Rule ID',
    'CERT C Ref',
    'Detection Pass',
    'Code Context Snippet',
  ];

  const findingsRows: (string | number)[][] = [findingsHeaders];
  for (const f of scanResult.findings) {
    findingsRows.push([
      sanitizeExcelValue(f.filePath),
      f.line,
      f.column,
      sanitizeExcelValue(f.functionName),
      sanitizeExcelValue(f.cwe),
      f.severity,
      sanitizeExcelValue(f.warning),
      sanitizeExcelValue(f.suggestion),
      f.fingerprint,
      sanitizeExcelValue(f.ruleId),
      sanitizeExcelValue(f.certId),
      f.passPhase.toUpperCase(),
      sanitizeExcelValue(f.codeSnippet),
    ]);
  }

  const wsFindings = XLSX.utils.aoa_to_sheet(findingsRows);
  XLSX.utils.book_append_sheet(wb, wsFindings, 'Detailed Findings');

  // ==========================================
  // SHEET 3: Safer Alternatives & Usage Examples
  // ==========================================
  const altHeaders = [
    'Rule ID',
    'Banned Functions',
    'CWE ID',
    'Severity',
    'Safer Alternative Name',
    'Example Reference File',
    'Unsafe Usage Example',
    'Safe Hardened Example',
    'Security Rationale',
  ];

  const altRows: (string | number)[][] = [altHeaders];
  for (const rule of ruleBase.rules) {
    for (const alt of rule.safer_alternatives) {
      altRows.push([
        sanitizeExcelValue(rule.id),
        sanitizeExcelValue(rule.functions.join(', ')),
        sanitizeExcelValue(rule.cwe),
        rule.severity,
        sanitizeExcelValue(alt.name),
        sanitizeExcelValue(alt.exampleFile || 'N/A'),
        sanitizeExcelValue(alt.unsafeCodeSnippet || 'N/A'),
        sanitizeExcelValue(alt.safeCodeSnippet || 'N/A'),
        sanitizeExcelValue(rule.rationale || rule.warning),
      ]);
    }
  }

  const wsAlternatives = XLSX.utils.aoa_to_sheet(altRows);
  XLSX.utils.book_append_sheet(wb, wsAlternatives, 'Safer Alternatives');

  // ==========================================
  // SHEET 4: Rule Catalogue (Auditor Traceability)
  // ==========================================
  const catalogueHeaders = [
    'Rule ID',
    'CERT C Standard',
    'MITRE CWE',
    'Severity (1-5)',
    'Strict Mode Only',
    'Target Functions',
    'Rule-base Version',
    'Rationale & Security Justification',
  ];

  const catalogueRows: (string | number)[][] = [catalogueHeaders];
  for (const rule of ruleBase.rules) {
    catalogueRows.push([
      sanitizeExcelValue(rule.id),
      sanitizeExcelValue(rule.cert_id || 'N/A'),
      sanitizeExcelValue(rule.cwe),
      rule.severity,
      rule.isStrictOnly ? 'YES' : 'NO',
      sanitizeExcelValue(rule.functions.join(', ')),
      sanitizeExcelValue(ruleBase.version),
      sanitizeExcelValue(rule.rationale || rule.warning),
    ]);
  }

  const wsCatalogue = XLSX.utils.aoa_to_sheet(catalogueRows);
  XLSX.utils.book_append_sheet(wb, wsCatalogue, 'Rule Catalogue');

  // Generate binary output and trigger download
  const wbOut = XLSX.write(wb, { bookType: 'xlsx', type: 'array' });
  const blob = new Blob([wbOut], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  saveAs(blob, fileName);
}
