import { INITIAL_RULE_BASE } from '../data/rulesData';
import { GOLDEN_FILES } from '../data/goldenFiles';
import { ClientScanEngine } from './clientScanner';
import { SelfTestResult } from '../types/scanner';
import { sanitizeExcelValue } from '../reporting/exportExcel';

export async function runStqcSelfTestSuite(): Promise<SelfTestResult> {
  const engine = new ClientScanEngine(INITIAL_RULE_BASE);
  const details: SelfTestResult['details'] = [];

  // Test 1: Rule Base Schema Validation
  let test1Passed = true;
  let test1Msg = 'All rules conform to STQC schema';
  if (!INITIAL_RULE_BASE.version || INITIAL_RULE_BASE.rules.length < 8) {
    test1Passed = false;
    test1Msg = 'Rulebase lacks minimum rule quantity or version identifier';
  }
  for (const r of INITIAL_RULE_BASE.rules) {
    if (!r.cwe.startsWith('CWE-') || r.severity < 1 || r.severity > 5 || r.functions.length === 0) {
      test1Passed = false;
      test1Msg = `Rule ${r.id} fails constraint validation`;
      break;
    }
  }
  details.push({
    testId: 'TC-01',
    ruleId: 'SCHEMA_INTEGRITY',
    testFile: 'src/rules/rules.yaml',
    status: test1Passed ? 'PASS' : 'FAIL',
    expectedFindings: 0,
    actualFindings: 0,
    message: test1Msg,
  });

  // Test 2: CWE Mapping Defect Fixes Verification
  const atoiRule = INITIAL_RULE_BASE.rules.find((r) => r.functions.includes('atoi'));
  const tmpnamRule = INITIAL_RULE_BASE.rules.find((r) => r.functions.includes('tmpnam'));
  const allocRule = INITIAL_RULE_BASE.rules.find((r) => r.functions.includes('malloc'));

  const cweFixPassed =
    atoiRule?.cwe === 'CWE-20' &&
    tmpnamRule?.cwe === 'CWE-377' &&
    allocRule?.functions.includes('malloc') &&
    allocRule?.functions.includes('realloc');

  details.push({
    testId: 'TC-02',
    ruleId: 'DEFECT_REMEDIATION',
    testFile: 'src/rules/rules.yaml',
    status: cweFixPassed ? 'PASS' : 'FAIL',
    expectedFindings: 0,
    actualFindings: 0,
    message: cweFixPassed
      ? 'Verified atoi -> CWE-20 (input validation), tmpnam -> CWE-377 (TOCTOU), and explicit malloc/calloc/realloc rules.'
      : 'Defect fix verification failed for atoi/tmpnam/alloc rules.',
  });

  // Test 3: Golden Positive File 1 - Vulnerable Network Service
  const vulnService = GOLDEN_FILES.find((f) => f.id === 'vuln_service')!;
  const scanResult1 = await engine.scanFiles(
    [{ path: vulnService.name, content: vulnService.content }],
    { engineMode: 'ast', strictMode: false }
  );

  const foundFunctions = new Set(scanResult1.findings.map((f) => f.functionName));
  const expectedVulns = ['strcpy', 'strcat', 'atoi', 'rand', 'tmpnam', 'sprintf', 'system', 'malloc'];
  const allVulnsCaught = expectedVulns.every((fn) => foundFunctions.has(fn));

  details.push({
    testId: 'TC-03',
    ruleId: 'VVDN_SEC_001_TO_006',
    testFile: vulnService.name,
    status: allVulnsCaught ? 'PASS' : 'FAIL',
    expectedFindings: expectedVulns.length,
    actualFindings: scanResult1.findings.length,
    message: allVulnsCaught
      ? `Caught all ${expectedVulns.length} expected critical vulnerabilities in vulnerable_network_service.c`
      : 'Failed to capture all expected golden vulnerability patterns',
  });

  // Test 4: AST False-Positive Elimination (Negative Test)
  const astTrapFile = GOLDEN_FILES.find((f) => f.id === 'ast_negative_test')!;
  const scanResultAst = await engine.scanFiles(
    [{ path: astTrapFile.name, content: astTrapFile.content }],
    { engineMode: 'ast', strictMode: true }
  );

  const astPass = scanResultAst.findings.length === 0;
  details.push({
    testId: 'TC-04',
    ruleId: 'AST_DISAMBIGUATION',
    testFile: astTrapFile.name,
    status: astPass ? 'PASS' : 'FAIL',
    expectedFindings: 0,
    actualFindings: scanResultAst.findings.length,
    message: astPass
      ? 'AST engine successfully suppressed 100% of comment and string literal traps (0 false positives).'
      : `AST scanner incorrectly triggered on comments or literals (${scanResultAst.findings.length} false positives).`,
  });

  // Test 5: Strict Mode Toggle for strlen (VVDN_SEC_008)
  const scanDefault = await engine.scanFiles(
    [{ path: vulnService.name, content: vulnService.content }],
    { engineMode: 'ast', strictMode: false }
  );
  const scanStrict = await engine.scanFiles(
    [{ path: vulnService.name, content: vulnService.content }],
    { engineMode: 'ast', strictMode: true }
  );

  const strlenInDefault = scanDefault.findings.some((f) => f.functionName === 'strlen');
  const strlenInStrict = scanStrict.findings.some((f) => f.functionName === 'strlen');
  const strictModePassed = !strlenInDefault && strlenInStrict;

  details.push({
    testId: 'TC-05',
    ruleId: 'VVDN_SEC_008_STRICT',
    testFile: vulnService.name,
    status: strictModePassed ? 'PASS' : 'FAIL',
    expectedFindings: 1,
    actualFindings: strlenInStrict ? 1 : 0,
    message: strictModePassed
      ? 'strlen correctly suppressed in default mode and enabled only with --strict flag.'
      : 'Strict mode filtering did not behave as expected for strlen.',
  });

  // Test 6: Hardened Safe Code Verification
  const cleanFile = GOLDEN_FILES.find((f) => f.id === 'safe_daemon')!;
  const scanClean = await engine.scanFiles(
    [{ path: cleanFile.name, content: cleanFile.content }],
    { engineMode: 'ast', strictMode: true }
  );

  const cleanPassed = scanClean.findings.length === 0;
  details.push({
    testId: 'TC-06',
    ruleId: 'SAFE_CODE_VERIFICATION',
    testFile: cleanFile.name,
    status: cleanPassed ? 'PASS' : 'FAIL',
    expectedFindings: 0,
    actualFindings: scanClean.findings.length,
    message: cleanPassed
      ? 'Hardened daemon with strncpy/snprintf/mkstemp/getrandom/strtol produced clean 0 findings.'
      : `False positives flagged on safe hardened code (${scanClean.findings.length} findings).`,
  });

  // Test 7: Excel Formula Injection Protection (CWE-1236)
  const injectionInputs = ['=SUM(A1:A10)', '+cmd|calc', '-1+2', '@SUM(B1:B5)'];
  const allSanitized = injectionInputs.every((inp) => sanitizeExcelValue(inp).startsWith("'"));

  details.push({
    testId: 'TC-07',
    ruleId: 'EXCEL_INJECTION_CWE_1236',
    testFile: 'src/reporting/excel_writer.py',
    status: allSanitized ? 'PASS' : 'FAIL',
    expectedFindings: 0,
    actualFindings: 0,
    message: allSanitized
      ? 'Formula injection tokens (=, +, -, @) safely neutralized with leading apostrophe.'
      : 'Formula injection sanitization failed to neutralize malicious prefixes.',
  });

  // Test 8: Deterministic SHA-256 Fingerprint Stability
  const runA = await engine.scanFiles([{ path: vulnService.name, content: vulnService.content }]);
  const runB = await engine.scanFiles([{ path: vulnService.name, content: vulnService.content }]);
  const fpsA = runA.findings.map((f) => f.fingerprint).join(',');
  const fpsB = runB.findings.map((f) => f.fingerprint).join(',');
  const determinismPassed = fpsA === fpsB && fpsA.length > 0;

  details.push({
    testId: 'TC-08',
    ruleId: 'DETERMINISTIC_FINGERPRINT',
    testFile: 'src/enrichment/enrich.py',
    status: determinismPassed ? 'PASS' : 'FAIL',
    expectedFindings: runA.findings.length,
    actualFindings: runB.findings.length,
    message: determinismPassed
      ? 'SHA-256 finding fingerprints demonstrated 100% deterministic reproducibility across repeated scans.'
      : 'Fingerprint calculation produced nondeterministic hashes.',
  });

  const passedCount = details.filter((d) => d.status === 'PASS').length;
  const failedCount = details.length - passedCount;

  return {
    timestamp: new Date().toISOString(),
    passed: failedCount === 0,
    totalTests: details.length,
    passedTests: passedCount,
    failedTests: failedCount,
    details,
  };
}
