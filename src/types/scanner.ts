export type SeverityLevel = 1 | 2 | 3 | 4 | 5;

export interface SaferAlternative {
  name: string;
  exampleFile?: string;
  safeCodeSnippet?: string;
  unsafeCodeSnippet?: string;
  description?: string;
  docsUrl?: string;
}

export interface Rule {
  id: string;
  cert_id?: string;
  functions: string[];
  cwe: string;
  severity: SeverityLevel;
  warning: string;
  suggestion: string;
  rationale?: string;
  isStrictOnly?: boolean;
  safer_alternatives: SaferAlternative[];
}

export interface RuleBase {
  version: string;
  lastUpdated: string;
  author: string;
  stqc_compliance_ref: string;
  rules: Rule[];
}

export interface Finding {
  id: string; // generated client ID
  filePath: string;
  line: number;
  column: number;
  functionName: string;
  cwe: string;
  severity: SeverityLevel;
  warning: string;
  suggestion: string;
  fingerprint: string; // SHA-256 hash of (filePath, line, functionName)
  ruleId: string;
  certId: string;
  codeSnippet: string;
  saferAlternatives: SaferAlternative[];
  passPhase: 'regex' | 'ast';
  isSuppressed?: boolean;
  suppressionReason?: string;
}

export interface ScanMetadata {
  toolVersion: string;
  ruleBaseVersion: string;
  timestamp: string;
  sourceDirectory: string;
  gitCommitHash?: string;
  totalFilesScanned: number;
  totalLinesOfCode: number;
  scanDurationMs: number;
  engineMode: 'hybrid' | 'ast' | 'regex';
  strictMode: boolean;
  failOnSeverity?: number;
  auditSignOff?: {
    auditorName?: string;
    organization?: string;
    reviewDate?: string;
    status: 'PENDING' | 'PASSED' | 'FAILED';
    notes?: string;
  };
}

export interface ScanResult {
  metadata: ScanMetadata;
  findings: Finding[];
  filesScanned: {
    path: string;
    lines: number;
    findingsCount: number;
    status: 'clean' | 'vulnerable';
  }[];
  summary: {
    totalFindings: number;
    bySeverity: Record<SeverityLevel, number>;
    byCwe: Record<string, number>;
    byFunction: Record<string, number>;
    topOffendingFiles: { file: string; count: number }[];
    exitCode: number;
  };
}

export interface GoldenTest {
  id: string;
  ruleId: string;
  certId: string;
  testFile: string;
  expectedCwe: string;
  expectedFunctions: string[];
  isNegativeTest: boolean; // should have 0 findings (e.g. in comments/strings)
  description: string;
}

export interface SelfTestResult {
  timestamp: string;
  passed: boolean;
  totalTests: number;
  passedTests: number;
  failedTests: number;
  details: {
    testId: string;
    ruleId: string;
    testFile: string;
    status: 'PASS' | 'FAIL';
    expectedFindings: number;
    actualFindings: number;
    message: string;
  }[];
}
