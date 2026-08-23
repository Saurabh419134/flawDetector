export const SRS_MARKDOWN = `# Software Requirement Specification (SRS)
## Banned Function Scanner Utility (STQC-Aligned)
**Document ID:** STQC-SRS-BFS-2026-V1  
**Target Standard:** STQC Certified Static Application Security Testing (SAST)  
**Revision:** 1.0.0 (August 2026)  
**Security Classification:** Engineering Specification  

---

### 1. Introduction & Purpose
The Banned Function Scanner Utility is an automated static code analysis tool designed to inspect C and C++ source code for unsafe, banned, and deprecated API functions known to cause memory corruption, command injection, time-of-check to time-of-use (TOCTOU) race conditions, and cryptographic weaknesses.

The utility is architected to satisfy **STQC (Standardisation Testing and Quality Certification)** audit standards, prioritizing:
1. **Deterministic Execution:** Producing identical output and SHA-256 finding fingerprints across recurring scans.
2. **Dual-Phase Hybrid Engine:** Fast regex pre-filter coupled with AST token and call-graph disambiguation to eliminate false positives in comments, string literals, and identifiers.
3. **Traceability:** Full bi-directional traceability from Rule ID to CERT C Guidelines, MITRE CWE IDs, and automated Golden Test suites.
4. **Formula Injection Sanitization (CWE-1236):** Automatic neutralisation of spreadsheet formulas (\`=\`, \`+\`, \`-\`, \`@\`) in generated Excel workbooks.

---

### 2. Severity Classification Scale (1 - 5)

| Severity Level | Severity Name | Description | Example Flaws |
| :--- | :--- | :--- | :--- |
| **5** | **Critical** | Remote Code Execution (RCE), Arbitrary Shell Execution, Uncontrolled Format String | \`system()\`, \`popen()\`, uncontrolled \`printf(user_str)\` |
| **4** | **High** | Direct Memory Corruption, Unbounded Buffer Overflows, Catastrophic APIs, TOCTOU Files | \`strcpy()\`, \`strcat()\`, \`sprintf()\`, \`gets()\`, \`tmpnam()\` |
| **3** | **Medium** | Silent Input Conversion Failure, Weak PRNG, Unchecked Allocations/Copies | \`atoi()\`, \`atof()\`, \`rand()\`, unchecked \`malloc()\`, \`memcpy()\` |
| **2** | **Low** | Unbounded Memory Scanning, Deprecated Interfaces (Opt-In Strict Mode) | \`strlen()\`, \`wcslen()\` on untrusted buffers |
| **1** | **Informational** | Code style, minor API divergence without immediate exploitability | Legacy typedef wrappers, non-standard naming |

---

### 3. Functional Requirements

- **FR-01: Hybrid Two-Phase Scanning:**
  - *Phase 1 (Regex):* Fast word-boundary search across candidate files.
  - *Phase 2 (AST):* Syntax-level call verification ignoring comments, macros, and string literals.
- **FR-02: Versioned Rule Knowledge Base:**
  - Stored in YAML with explicit semver versioning (\`rules.yaml\`). Failure to parse causes immediate execution termination.
- **FR-03: Finding Fingerprinting:**
  - Every finding computes \`SHA256(filePath + ":" + line + ":" + functionName)\` to maintain identity across codebase refactorings.
- **FR-04: Report Generation:**
  - 4-Sheet Excel workbook with Formula Injection mitigation.
  - Paginated PDF report with executive summary, severity charts, and syntax-highlighted remediation snippets.
- **FR-05: Strict Mode Control:**
  - Low-severity rules (such as \`strlen\`) require the explicit \`--strict\` CLI flag to prevent noise.
- **FR-06: STQC Self-Test Suite:**
  - Standalone verification flag (\`--self-test\`) that scans golden test files and compares against exact expected findings.
- **FR-07: CI/CD Quality Gating:**
  - Configurable exit codes using \`--fail-on-severity <LEVEL>\`.
`;

export const TEST_PLAN_MARKDOWN = `# STQC Verification & Validation Test Plan
## Banned Function Scanner Utility
**Document ID:** STQC-TP-BFS-2026-V1  
**Target Framework:** Python 3.11+ / \`pytest\` / \`libclang\` AST  

---

### 1. Test Strategy Overview
Testing for the Banned Function Scanner encompasses unit tests, golden file regression tests, false-positive suppression validation, and report output integrity testing.

\`\`\`
+-------------------------------------------------------------+
|                     STQC Test Hierarchy                     |
+-------------------------------------------------------------+
|  Level 1: Rule Base Integrity & Schema Validation (YAML)   |
|  Level 2: Golden Vulnerability Assertion (Positive Tests)  |
|  Level 3: Comment & String Literal AST Filter (Negatives)  |
|  Level 4: Excel Formula Injection Neutralization Test      |
|  Level 5: End-to-End CLI Pipeline & Exit Code Validation   |
+-------------------------------------------------------------+
\`\`\`

### 2. Test Cases Specification

| Test ID | Test Category | Target Component | Description & Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-01** | Rule Schema | \`rules.yaml\` | Validates all rules contain valid CWE, CERT ID, severity (1-5), and non-empty alternatives. |
| **TC-02** | Buffer Overflow | \`VVDN_SEC_001\` | Scans \`vulnerable_network_service.c\` and asserts \`strcpy\`, \`strcat\`, \`sprintf\` are flagged. |
| **TC-03** | Command Injection | \`VVDN_SEC_005\` | Verifies \`system()\` invocation produces Severity 5 finding with CWE-78. |
| **TC-04** | Input Conversion | \`VVDN_SEC_003\` | Confirms \`atoi\` is mapped strictly to **CWE-20** (unvalidated input), NOT CWE-190. |
| **TC-05** | Temp File TOCTOU | \`VVDN_SEC_004\` | Confirms \`tmpnam\` maps to **CWE-377**, NOT generic CWE-676. |
| **TC-06** | False Positive Guard | \`ast_scanner\` | Scans \`comments_and_strings_traps.c\`. AST engine MUST report exactly **0 findings**. |
| **TC-07** | Strict Mode Gate | \`VVDN_SEC_008\` | Asserts \`strlen\` is ignored in default mode and flagged only when \`--strict\` is enabled. |
| **TC-08** | Excel Injection | \`excel_writer\` | Tests payload \`=CMD|' /C calc'!A0\` in file names or warnings; asserts leading \`'\` is prepended. |
| **TC-09** | Determinism Test | \`enrich.py\` | Runs 100 consecutive scans on identical file; verifies SHA-256 fingerprints match 100%. |
`;

export const TRACEABILITY_MATRIX_MARKDOWN = `# Requirement & Rule Traceability Matrix (RTM)
## STQC Alignment Verification
**Document ID:** STQC-RTM-BFS-2026-V1  
**Generated Date:** 2026-08-23 (UTC)  
**Rule Base Version:** 1.0.0  

This matrix certifies 100% test coverage from functional rule definitions to CERT C standards, MITRE CWE IDs, and automated golden test fixtures.

| Rule ID | CERT C Ref | MITRE CWE | Primary Banned Functions | Severity | Golden Test Fixture | Expected Result |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **VVDN_SEC_001** | STR07-C | **CWE-120** | \`strcpy, strcat, sprintf, gets\` | 4-5 | \`vulnerable_network_service.c\` | Flagged (Lines 18, 21, 35) |
| **VVDN_SEC_002** | MEM32-C | **CWE-252** | \`malloc, calloc, realloc\` | 3 | \`memory_controller.c\` | Flagged (Lines 27, 28) |
| **VVDN_SEC_003** | ERR34-C | **CWE-20** | \`atoi, atof, atol, atoll\` | 3 | \`vulnerable_network_service.c\` | Flagged (Line 24) |
| **VVDN_SEC_004** | FIO21-C | **CWE-377** | \`tmpnam, tempnam, mktemp\` | 4 | \`vulnerable_network_service.c\` | Flagged (Line 30) |
| **VVDN_SEC_005** | ENV33-C | **CWE-78** | \`system, popen, exec*\` | 5 | \`vulnerable_network_service.c\` | Flagged (Line 38) |
| **VVDN_SEC_006** | MSC30-C | **CWE-338** | \`rand, srand, drand48\` | 3 | \`vulnerable_network_service.c\` | Flagged (Line 27) |
| **VVDN_SEC_007** | MEM07-C | **CWE-120** | \`memcpy, bcopy\` | 3 | \`memory_controller.c\` | Flagged (Line 24) |
| **VVDN_SEC_008** | STR31-C | **CWE-126** | \`strlen, wcslen\` | 2 | \`vulnerable_network_service.c\` | Flagged only with \`--strict\` |
| **VVDN_SEC_009** | FIO30-C | **CWE-134** | \`printf, fprintf\` (var fmt) | 5 | \`memory_controller.c\` | Flagged (Line 31) |
| **VVDN_SEC_010** | FIO34-C | **CWE-120** | \`scanf, fscanf, sscanf\` | 4 | \`memory_controller.c\` | Flagged (Line 35) |
| **AST_DISAMBIG** | SEC-AST | **N/A** | Comment/String Traps | N/A | \`comments_and_strings_traps.c\` | **0 findings (PASS)** |
`;

export const USER_MANUAL_MARKDOWN = `# User Manual & Operational Guide
## Banned Function Scanner Utility (CLI & Web)
**Version:** 1.0.0  

---

### 1. Installation

#### Prerequisites
- Python 3.11 or higher
- \`libclang\` library installed (\`apt-get install libclang-dev\` or via wheel)
- Standard packaging tool \`pip\`

\`\`\`bash
# Clone and install in editable mode
git clone https://github.com/vvdn/banned-scanner.git
cd banned-scanner
pip install -e .
\`\`\`

---

### 2. Command Line Interface (CLI) Syntax

\`\`\`bash
banned-scanner [COMMAND] [OPTIONS]
\`\`\`

#### Commands:
- \`scan <path>\`: Perform static analysis across C/C++ files in the specified path.
- \`--self-test\`: Execute the internal STQC golden validation test suite and output verification matrix.
- \`rules\`: List all active rules, severity ratings, and CWE definitions.

#### Options & Flags:
| Flag | Description | Default |
| :--- | :--- | :--- |
| \`--strict\` | Enable low-severity checks (e.g. \`strlen\`, \`wcslen\`) | Disabled |
| \`--engine [hybrid\|ast\|regex]\` | Select scanning engine mode | \`hybrid\` |
| \`--format [xlsx,pdf,sarif,json]\` | Comma-separated output formats | \`xlsx,pdf\` |
| \`--output-dir <DIR>\` | Directory where reports are saved | \`./reports\` |
| \`--fail-on-severity <1-5>\` | Exit with code 1 if findings at or above this level occur | \`4\` |
| \`--include <GLOB>\` | Include matching file patterns | \`*.c,*.h,*.cpp,*.hpp\` |
| \`--exclude <GLOB>\` | Exclude matching paths or patterns | \`build/**,test/**\` |
| \`--rule-base <PATH>\` | Path to custom \`rules.yaml\` file | Bundled rulebase |

---

### 3. Example Usage Scenarios

\`\`\`bash
# 1. Standard CI scan with PDF and Excel reports
banned-scanner scan ./src --format xlsx,pdf --output-dir ./audit_artifacts

# 2. Strict audit scan failing on Medium severity (3) or above
banned-scanner scan ./firmware --strict --fail-on-severity 3

# 3. STQC standalone compliance demonstration
banned-scanner --self-test
\`\`\`
`;

export const README_MARKDOWN = `# Banned Function Scanner Utility (STQC-Aligned)

A high-assurance static analysis utility engineered in Python 3.11+ to scan C/C++ codebases for unsafe API calls, enrich findings with CWE mappings & CERT C rules, and produce audit-grade Excel (.xlsx) and PDF reports for **STQC (Standardisation Testing and Quality Certification)** compliance.

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![STQC](https://img.shields.io/badge/STQC-Audit%20Aligned-green.svg)](docs/SRS.md)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

---

## Key Capabilities

- **Hybrid Scanner Engine:** Fast regex pre-pass combined with accurate AST analysis via \`libclang\` to eliminate false positives in comments and strings.
- **Fixed Prototype Flaws:**
  - Explicit \`malloc\`, \`calloc\`, \`realloc\` recognition (not dead bare \`alloc\` regex).
  - \`atoi\`/\`atof\` mapped strictly to **CWE-20** (unvalidated input).
  - \`tmpnam\`/\`mktemp\` mapped to **CWE-377** (insecure temporary file).
  - Opt-in strict mode for \`strlen\`/\`wcslen\` to prevent developer fatigue.
  - Added high-value checks: \`system\`, \`popen\`, \`exec*\` (CWE-78), \`rand\` (CWE-338 weak PRNG), unchecked \`memcpy\`.
- **STQC Audit Compliance:**
  - Deterministic SHA-256 fingerprinting.
  - 4-Sheet Excel workbook with CWE-1236 formula injection protection.
  - Paginated PDF report with executive cover sheet and reviewer sign-off block.
  - Self-test suite (\`--self-test\`) runnable standalone during audit reviews.
  - Bi-directional Requirement & Traceability Matrix (\`docs/traceability_matrix.md\`).

---

## Quick Start

\`\`\`bash
# 1. Install package
pip install -e .

# 2. Run scan
banned-scanner scan ./src --strict --format xlsx,pdf

# 3. Run STQC Self-Test Suite
banned-scanner --self-test
\`\`\`
`;
