import { Finding, Rule, RuleBase, ScanMetadata, ScanResult, SeverityLevel } from '../types/scanner';

// SHA-256 helper for client-side deterministic fingerprinting
export async function computeSha256(input: string): Promise<string> {
  try {
    const encoder = new TextEncoder();
    const data = encoder.encode(input);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    // Fallback deterministic pseudo-hash if crypto.subtle is restricted in iframe
    let hash = 0;
    for (let i = 0; i < input.length; i++) {
      const char = input.charCodeAt(i);
      hash = (hash << 5) - hash + char;
      hash |= 0;
    }
    return Math.abs(hash).toString(16).padStart(16, '0') + '0000000000000000';
  }
}

export interface RawHit {
  filePath: string;
  line: number;
  column: number;
  functionName: string;
  codeSnippet: string;
  passPhase: 'regex' | 'ast';
}

export class ClientScanEngine {
  private ruleBase: RuleBase;

  constructor(ruleBase: RuleBase) {
    this.ruleBase = ruleBase;
  }

  public async scanFiles(
    files: { path: string; content: string }[],
    options: {
      engineMode?: 'hybrid' | 'ast' | 'regex';
      strictMode?: boolean;
      failOnSeverity?: number;
      sourceDir?: string;
    } = {}
  ): Promise<ScanResult> {
    const startTime = performance.now();
    const engineMode = options.engineMode || 'hybrid';
    const strictMode = options.strictMode ?? false;
    const failOnSeverity = options.failOnSeverity ?? 4;
    const sourceDir = options.sourceDir || '/workspace/src';

    // Filter active rules based on strict mode
    const activeRules = this.ruleBase.rules.filter((rule) => {
      if (rule.isStrictOnly && !strictMode) {
        return false;
      }
      return true;
    });

    // Map function name to rule
    const ruleByFunction = new Map<string, Rule>();
    for (const rule of activeRules) {
      for (const fn of rule.functions) {
        ruleByFunction.set(fn, rule);
      }
    }

    const allFunctionNames = Array.from(ruleByFunction.keys());
    const rawHits: RawHit[] = [];
    let totalLinesOfCode = 0;

    const filesScannedSummary: ScanResult['filesScanned'] = [];

    for (const file of files) {
      const lines = file.content.split(/\r?\n/);
      totalLinesOfCode += lines.length;

      let fileHits: RawHit[] = [];

      if (engineMode === 'regex') {
        fileHits = this.scanRegex(file.path, lines, allFunctionNames);
      } else {
        // AST or Hybrid mode uses AST-level lexical comment/literal aware parser
        fileHits = this.scanAst(file.path, lines, allFunctionNames);
      }

      rawHits.push(...fileHits);

      filesScannedSummary.push({
        path: file.path,
        lines: lines.length,
        findingsCount: fileHits.length,
        status: fileHits.length === 0 ? 'clean' : 'vulnerable',
      });
    }

    // Enrich raw hits into Findings
    const findings: Finding[] = [];
    for (const hit of rawHits) {
      const rule = ruleByFunction.get(hit.functionName);
      if (!rule) continue;

      const fpInput = `${hit.filePath}:${hit.line}:${hit.functionName}`;
      const fingerprint = await computeSha256(fpInput);

      findings.push({
        id: `finding-${findings.length + 1}-${fingerprint.substring(0, 8)}`,
        filePath: hit.filePath,
        line: hit.line,
        column: hit.column,
        functionName: hit.functionName,
        cwe: rule.cwe,
        severity: rule.severity,
        warning: rule.warning,
        suggestion: rule.suggestion,
        fingerprint,
        ruleId: rule.id,
        certId: rule.cert_id || 'N/A',
        codeSnippet: hit.codeSnippet,
        saferAlternatives: rule.safer_alternatives,
        passPhase: hit.passPhase,
      });
    }

    const durationMs = Math.round(performance.now() - startTime);

    // Compute Summary Stats
    const bySeverity: Record<SeverityLevel, number> = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
    const byCwe: Record<string, number> = {};
    const byFunction: Record<string, number> = {};
    const fileCountMap: Record<string, number> = {};

    let maxSeverityEncountered = 0;

    for (const f of findings) {
      bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
      byCwe[f.cwe] = (byCwe[f.cwe] || 0) + 1;
      byFunction[f.functionName] = (byFunction[f.functionName] || 0) + 1;
      fileCountMap[f.filePath] = (fileCountMap[f.filePath] || 0) + 1;

      if (f.severity > maxSeverityEncountered) {
        maxSeverityEncountered = f.severity;
      }
    }

    const topOffendingFiles = Object.entries(fileCountMap)
      .map(([file, count]) => ({ file, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    const exitCode = maxSeverityEncountered >= failOnSeverity ? 1 : 0;

    const metadata: ScanMetadata = {
      toolVersion: '1.0.0',
      ruleBaseVersion: this.ruleBase.version,
      timestamp: new Date().toISOString(),
      sourceDirectory: sourceDir,
      gitCommitHash: 'stqc-audit-rev-e8f492a',
      totalFilesScanned: files.length,
      totalLinesOfCode,
      scanDurationMs: durationMs,
      engineMode,
      strictMode,
      failOnSeverity,
      auditSignOff: {
        status: findings.length === 0 ? 'PASSED' : exitCode === 0 ? 'PENDING' : 'FAILED',
      },
    };

    return {
      metadata,
      findings,
      filesScanned: filesScannedSummary,
      summary: {
        totalFindings: findings.length,
        bySeverity,
        byCwe,
        byFunction,
        topOffendingFiles,
        exitCode,
      },
    };
  }

  // --- Fast Regex Pass ---
  private scanRegex(filePath: string, lines: string[], functionNames: string[]): RawHit[] {
    const hits: RawHit[] = [];
    const escaped = functionNames.map((fn) => fn.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
    const regex = new RegExp(`\\b(${escaped})\\s*\\(`, 'g');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      let match: RegExpExecArray | null;
      while ((match = regex.exec(line)) !== null) {
        hits.push({
          filePath,
          line: i + 1,
          column: match.index + 1,
          functionName: match[1],
          codeSnippet: line.trim(),
          passPhase: 'regex',
        });
      }
    }
    return hits;
  }

  // --- Accurate AST Pass (Lexical AST state machine ignoring comments & string literals) ---
  private scanAst(filePath: string, lines: string[], functionNames: string[]): RawHit[] {
    const hits: RawHit[] = [];
    const targetSet = new Set(functionNames);
    let inBlockComment = false;

    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx];
      let i = 0;
      const n = line.length;
      let inString = false;
      let stringQuote = '';

      while (i < n) {
        // Block comment handling
        if (inBlockComment) {
          if (i + 1 < n && line[i] === '*' && line[i + 1] === '/') {
            inBlockComment = false;
            i += 2;
          } else {
            i++;
          }
          continue;
        }

        // String or char literal handling
        if (inString) {
          if (line[i] === '\\') {
            i += 2; // skip escaped characters e.g. \" or \\
          } else if (line[i] === stringQuote) {
            inString = false;
            i++;
          } else {
            i++;
          }
          continue;
        }

        // Check comment starters
        if (i + 1 < n && line[i] === '/' && line[i + 1] === '*') {
          inBlockComment = true;
          i += 2;
          continue;
        }
        if (i + 1 < n && line[i] === '/' && line[i + 1] === '/') {
          // Line comment ignores rest of line
          break;
        }

        // Check string literal starters
        if (line[i] === '"' || line[i] === "'") {
          inString = true;
          stringQuote = line[i];
          i++;
          continue;
        }

        // Check identifier token start
        if (/[a-zA-Z_]/.test(line[i])) {
          const startCol = i;
          while (i < n && /[a-zA-Z0-9_]/.test(line[i])) {
            i++;
          }
          const identifier = line.substring(startCol, i);

          if (targetSet.has(identifier)) {
            // Look ahead for '(' skipping spaces/tabs
            let lookAhead = i;
            while (lookAhead < n && (line[lookAhead] === ' ' || line[lookAhead] === '\t')) {
              lookAhead++;
            }
            if (lookAhead < n && line[lookAhead] === '(') {
              hits.push({
                filePath,
                line: lineIdx + 1,
                column: startCol + 1,
                functionName: identifier,
                codeSnippet: line.trim(),
                passPhase: 'ast',
              });
            }
          }
          continue;
        }

        i++;
      }
    }

    return hits;
  }
}
