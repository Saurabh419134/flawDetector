import { Rule, RuleBase } from '../types/scanner';

export const INITIAL_RULE_BASE: RuleBase = {
  version: '1.0.0',
  lastUpdated: '2026-08-23',
  author: 'VVDN Technologies & STQC Compliance Team',
  stqc_compliance_ref: 'STQC/SEC-AUDIT/C-CPP/2026/V1',
  rules: [
    {
      id: 'VVDN_SEC_001',
      cert_id: 'STR07-C',
      functions: ['strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets'],
      cwe: 'CWE-120',
      severity: 4,
      warning: 'Potential buffer overflow risk via unbounded string destination copy',
      suggestion: 'Use bounded variants (snprintf, strncpy, strlcpy, strlcat) or bounds-checked string abstractions',
      rationale: 'Unbounded copy functions assume the destination buffer is sufficiently sized without verifying byte limits. When fed untrusted input or longer strings, adjacent memory is overwritten, enabling arbitrary code execution or segmentation faults.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'strncpy',
          exampleFile: 'examples/strncpy_usage.c',
          description: 'Bounded string copy with explicit destination length limit.',
          safeCodeSnippet: 'strncpy(dest, src, sizeof(dest) - 1);\ndest[sizeof(dest) - 1] = \'\\0\';',
          unsafeCodeSnippet: 'strcpy(dest, src); // Unbounded copy',
          docsUrl: 'https://cwe.mitre.org/data/definitions/120.html',
        },
        {
          name: 'snprintf',
          exampleFile: 'examples/snprintf_usage.c',
          description: 'Formatted printing with guaranteed truncation and NUL termination.',
          safeCodeSnippet: 'snprintf(buffer, sizeof(buffer), "%s %d", user_str, count);',
          unsafeCodeSnippet: 'sprintf(buffer, "%s %d", user_str, count); // Buffer overflow vulnerability',
          docsUrl: 'https://wiki.sei.cmu.edu/confluence/display/c/STR07-C.+Use+the+bounds-checking+interfaces+for+string+manipulation',
        },
        {
          name: 'fgets (replaces gets)',
          exampleFile: 'examples/fgets_usage.c',
          description: 'Reads line with explicit maximum buffer size, eliminating gets() catastrophic flaws.',
          safeCodeSnippet: 'if (fgets(buffer, sizeof(buffer), stdin) != NULL) { /* sanitize newline */ }',
          unsafeCodeSnippet: 'gets(buffer); // Catastrophic flaw, removed in C11',
          docsUrl: 'https://cwe.mitre.org/data/definitions/242.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_002',
      cert_id: 'MEM32-C',
      functions: ['malloc', 'calloc', 'realloc'],
      cwe: 'CWE-252',
      severity: 3,
      warning: 'Dynamic heap allocation requires explicit NULL check and multiplication overflow validation',
      suggestion: 'Always check if return pointer is NULL before dereferencing, and check for size arithmetic overflows.',
      rationale: 'Bare memory allocations can return NULL on out-of-memory conditions. Dereferencing unchecked pointers causes instant crashes (DoS) or exploitable NULL pointer dereferences. Additionally, calculating byte sizes like (n * sizeof(T)) must guard against integer wraparound.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'Safe malloc check pattern',
          exampleFile: 'examples/malloc_check_usage.c',
          description: 'Immediate NULL verification and safe integer overflow check before allocation.',
          safeCodeSnippet: 'size_t total_bytes;\nif (__builtin_mul_overflow(count, sizeof(item_t), &total_bytes)) {\n    handle_error();\n}\nitem_t *ptr = malloc(total_bytes);\nif (ptr == NULL) {\n    handle_oom_recovery();\n}',
          unsafeCodeSnippet: 'item_t *ptr = malloc(count * sizeof(item_t));\nptr->val = 10; // Crash if NULL',
          docsUrl: 'https://wiki.sei.cmu.edu/confluence/display/c/MEM32-C.+Detect+and+handle+memory+allocation+errors',
        },
      ],
    },
    {
      id: 'VVDN_SEC_003',
      cert_id: 'ERR34-C',
      functions: ['atoi', 'atof', 'atol', 'atoll'],
      cwe: 'CWE-20',
      severity: 3,
      warning: 'Silent input conversion failure without error detection or range validation',
      suggestion: 'Replace with strtol, strtoll, or strtod with endptr validation and errno range checks.',
      rationale: 'atoi/atof cannot distinguish between a valid "0" and a conversion error (such as invalid alphanumeric characters). They also exhibit undefined behavior upon arithmetic overflow/underflow, silently corrupting security checks and access permissions.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'strtol / strtoll with endptr & errno',
          exampleFile: 'examples/strtol_usage.c',
          description: 'Robust string-to-integer conversion with boundary validation.',
          safeCodeSnippet: 'char *endptr;\nerrno = 0;\nlong val = strtol(input_str, &endptr, 10);\nif (errno == ERANGE || endptr == input_str || *endptr != \'\\0\') {\n    // report invalid numeric input\n}',
          unsafeCodeSnippet: 'int val = atoi(input_str); // Silently returns 0 on error, no overflow check',
          docsUrl: 'https://wiki.sei.cmu.edu/confluence/display/c/ERR34-C.+Detect+errors+when+converting+a+string+to+a+number',
        },
      ],
    },
    {
      id: 'VVDN_SEC_004',
      cert_id: 'FIO21-C',
      functions: ['tmpnam', 'tempnam', 'mktemp'],
      cwe: 'CWE-377',
      severity: 4,
      warning: 'Insecure temporary file creation leading to Time-of-Check to Time-of-Use (TOCTOU) race conditions',
      suggestion: 'Use atomic file descriptor creators like mkstemp, mkdtemp, or open with O_CREAT | O_EXCL.',
      rationale: 'Generating temporary filenames separately from file creation creates a race window. An attacker can create a symlink with that name before your application opens it, leading to arbitrary file overwrite with elevated privileges.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'mkstemp',
          exampleFile: 'examples/mkstemp_usage.c',
          description: 'Atomically creates and opens unique temporary file with exclusive 0600 permissions.',
          safeCodeSnippet: 'char template[] = "/tmp/audit_log_XXXXXX";\nint fd = mkstemp(template);\nif (fd == -1) {\n    perror("mkstemp failed");\n} else {\n    // write securely through fd\n    close(fd);\n}',
          unsafeCodeSnippet: 'char *filename = tmpnam(NULL); // TOCTOU race vulnerability\nFILE *fp = fopen(filename, "w");',
          docsUrl: 'https://cwe.mitre.org/data/definitions/377.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_005',
      cert_id: 'ENV33-C',
      functions: ['system', 'popen', 'execl', 'execlp', 'execle', 'execv', 'execvp', 'execvpe'],
      cwe: 'CWE-78',
      severity: 5,
      warning: 'Command injection vulnerability via subshell invocation with unescaped input',
      suggestion: 'Avoid shell execution. Use execve() with explicit argument arrays, or sanitised child process execution (posix_spawn) with restricted environments.',
      rationale: 'Passing strings to system() invokes /bin/sh. If any part of the string contains user-controlled data with shell metacharacters (; & | ` $), arbitrary commands are executed in the security context of the current process.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'execve / posix_spawn',
          exampleFile: 'examples/execve_usage.c',
          description: 'Executes binary directly without invoking a shell interpreter, neutralizing metacharacters.',
          safeCodeSnippet: 'char *const args[] = {"/usr/bin/ping", "-c", "1", sanitized_ip, NULL};\nchar *const env[] = {NULL};\nexecve(args[0], args, env);',
          unsafeCodeSnippet: 'char cmd[256];\nsprintf(cmd, "ping -c 1 %s", user_ip);\nsystem(cmd); // Command injection if user_ip contains "; rm -rf /"',
          docsUrl: 'https://cwe.mitre.org/data/definitions/78.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_006',
      cert_id: 'MSC30-C',
      functions: ['rand', 'srand', 'drand48', 'random'],
      cwe: 'CWE-338',
      severity: 3,
      warning: 'Predictable pseudo-random number generator (PRNG) is cryptographically insecure',
      suggestion: 'Use CSPRNG such as getrandom(), /dev/urandom, arc4random_buf(), or OpenSSL RAND_bytes().',
      rationale: 'Standard rand() is a linear congruential generator with short periods and predictable state. Using it for session tokens, encryption keys, nonce generation, or challenge-response leads to complete authentication bypass.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'getrandom / arc4random_buf',
          exampleFile: 'examples/csprng_usage.c',
          description: 'Kernel-backed cryptographically secure random bytes generator.',
          safeCodeSnippet: '#include <sys/random.h>\nuint8_t token[32];\nif (getrandom(token, sizeof(token), 0) != sizeof(token)) {\n    handle_crypto_failure();\n}',
          unsafeCodeSnippet: 'int token = rand(); // Fully predictable from seed or observed outputs',
          docsUrl: 'https://cwe.mitre.org/data/definitions/338.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_007',
      cert_id: 'MEM07-C',
      functions: ['memcpy', 'bcopy'],
      cwe: 'CWE-120',
      severity: 3,
      warning: 'Unchecked memory copy without boundary verification or potential memory overlap',
      suggestion: 'Validate that source and destination buffer sizes exceed byte count; use memmove() if memory regions might overlap.',
      rationale: 'memcpy does not support overlapping memory regions (resulting in undefined behavior) and will blindly copy N bytes beyond destination bounds if the length parameter is not strictly bounded.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'Validated memcpy / memmove',
          exampleFile: 'examples/memcpy_usage.c',
          description: 'Explicit buffer capacity assertion and overlap safety with memmove.',
          safeCodeSnippet: 'if (num_bytes <= sizeof(dest_buf) && num_bytes <= sizeof(src_buf)) {\n    memmove(dest_buf, src_buf, num_bytes);\n}',
          unsafeCodeSnippet: 'memcpy(dest_buf, src_buf, payload_len); // Undefined behavior on overlap & potential overflow',
          docsUrl: 'https://wiki.sei.cmu.edu/confluence/display/c/MEM07-C.+Ensure+that+the+arguments+to+memcpy_s+and+memmove_s+do+not+overlap',
        },
      ],
    },
    {
      id: 'VVDN_SEC_008',
      cert_id: 'STR31-C',
      functions: ['strlen', 'wcslen'],
      cwe: 'CWE-126',
      severity: 2,
      warning: 'Unbounded string length inspection without maximum read bounds (Opt-in strict rule)',
      suggestion: 'Use strnlen / wcsnlen with an explicit maximum buffer search limit to avoid out-of-bounds reads on non-NUL-terminated strings.',
      rationale: 'strlen scans memory until a NUL byte is encountered. If an attacker delivers a non-terminated buffer, strlen reads past the allocated heap/stack boundary, triggering memory leaks or segmentation faults.',
      isStrictOnly: true, // Opt-in strict rule
      safer_alternatives: [
        {
          name: 'strnlen',
          exampleFile: 'examples/strnlen_usage.c',
          description: 'Bounded string length lookup with maxlen cap.',
          safeCodeSnippet: 'size_t len = strnlen(input_buffer, sizeof(input_buffer));\nif (len >= sizeof(input_buffer)) {\n    // Input was not null terminated in expected bounds\n}',
          unsafeCodeSnippet: 'size_t len = strlen(untrusted_buffer); // Can read into out-of-bounds memory',
          docsUrl: 'https://cwe.mitre.org/data/definitions/126.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_009',
      cert_id: 'FIO30-C',
      functions: ['printf', 'fprintf', 'vprintf', 'vfprintf', 'syslog'],
      cwe: 'CWE-134',
      severity: 5,
      warning: 'Potential format string vulnerability when format parameter is non-literal or user-controlled',
      suggestion: 'Always supply a constant string literal format specifier (e.g. printf("%s", user_str) rather than printf(user_str)).',
      rationale: 'Passing user input directly as the format string argument permits attackers to read arbitrary stack/heap memory via %x/%s tokens and write to arbitrary memory locations via the %n specifier.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'Constant format string with %s specifier',
          exampleFile: 'examples/format_string_usage.c',
          description: 'Prevents interpreting user input characters as formatting directives.',
          safeCodeSnippet: 'printf("%s", user_message);\nfprintf(stderr, "%s\n", log_entry);',
          unsafeCodeSnippet: 'printf(user_message); // Critical format string vulnerability',
          docsUrl: 'https://cwe.mitre.org/data/definitions/134.html',
        },
      ],
    },
    {
      id: 'VVDN_SEC_010',
      cert_id: 'FIO34-C',
      functions: ['scanf', 'fscanf', 'sscanf', 'vscanf'],
      cwe: 'CWE-120',
      severity: 4,
      warning: 'Unbounded string extraction in scanf family without explicit buffer width constraints',
      suggestion: 'Always include field width limits in format specifiers (e.g. %63s for a 64-byte buffer) or use fgets + parsing.',
      rationale: 'Using %s in scanf without a width constraint (like %s instead of %255s) writes arbitrary-length input until whitespace is encountered, immediately causing stack buffer overflows.',
      isStrictOnly: false,
      safer_alternatives: [
        {
          name: 'Bounded width format specifier',
          exampleFile: 'examples/scanf_bounded_usage.c',
          description: 'Explicitly limits the number of bytes stored into target array.',
          safeCodeSnippet: 'char username[32];\nif (scanf("%31s", username) == 1) {\n    // safely bounded to 31 chars + NUL\n}',
          unsafeCodeSnippet: 'char username[32];\nscanf("%s", username); // Overflow if input > 31 characters',
          docsUrl: 'https://wiki.sei.cmu.edu/confluence/display/c/FIO34-C.+Distinguish+between+characters+read+from+a+file+and+EOF+or+WEOF',
        },
      ],
    },
  ],
};

export const RULES_YAML_CONTENT = `# ==============================================================================
# Banned Function Scanner - Rule Knowledge Base (STQC Audit Aligned)
# Schema Version: 1.0.0
# Reference: STQC/SEC-AUDIT/C-CPP/2026/V1
# ==============================================================================

version: "1.0.0"
author: "VVDN Technologies & STQC Compliance Team"
last_updated: "2026-08-23"
stqc_compliance_ref: "STQC/SEC-AUDIT/C-CPP/2026/V1"

rules:
  - id: VVDN_SEC_001
    cert_id: STR07-C
    functions: [strcpy, strcat, sprintf, vsprintf, gets]
    cwe: CWE-120
    severity: 4
    warning: "Potential buffer overflow risk via unbounded string destination copy"
    suggestion: "Use bounded variants (snprintf, strncpy, strlcpy) or safe string libraries"
    rationale: "Unbounded copy functions assume the destination buffer is sufficiently sized without verifying byte limits. When fed untrusted input, adjacent memory is overwritten."
    safer_alternatives:
      - name: strncpy
        example_file: examples/strncpy_usage.c
      - name: snprintf
        example_file: examples/snprintf_usage.c
      - name: fgets
        example_file: examples/fgets_usage.c

  - id: VVDN_SEC_002
    cert_id: MEM32-C
    functions: [malloc, calloc, realloc]
    cwe: CWE-252
    severity: 3
    warning: "Dynamic heap allocation requires explicit NULL check and multiplication overflow validation"
    suggestion: "Always check if return pointer is NULL before dereferencing, and check for size arithmetic overflows."
    rationale: "Allocations can return NULL on out-of-memory. Dereferencing unchecked pointers causes DoS crashes or exploitable NULL pointer dereference."
    safer_alternatives:
      - name: safe_malloc_check
        example_file: examples/malloc_check_usage.c

  - id: VVDN_SEC_003
    cert_id: ERR34-C
    functions: [atoi, atof, atol, atoll]
    cwe: CWE-20
    severity: 3
    warning: "Silent input conversion failure without error detection or range validation"
    suggestion: "Replace with strtol, strtoll, or strtod with endptr validation and errno range checks."
    rationale: "atoi/atof cannot distinguish between valid 0 and conversion error, and have undefined behavior on integer overflow."
    safer_alternatives:
      - name: strtol_with_endptr
        example_file: examples/strtol_usage.c

  - id: VVDN_SEC_004
    cert_id: FIO21-C
    functions: [tmpnam, tempnam, mktemp]
    cwe: CWE-377
    severity: 4
    warning: "Insecure temporary file creation leading to Time-of-Check to Time-of-Use (TOCTOU) race conditions"
    suggestion: "Use atomic file descriptor creators like mkstemp, mkdtemp, or open with O_CREAT | O_EXCL."
    rationale: "Generating temporary filenames separately from file creation creates a race window for symlink attacks."
    safer_alternatives:
      - name: mkstemp
        example_file: examples/mkstemp_usage.c

  - id: VVDN_SEC_005
    cert_id: ENV33-C
    functions: [system, popen, execl, execlp, execle, execv, execvp, execvpe]
    cwe: CWE-78
    severity: 5
    warning: "Command injection vulnerability via subshell invocation with unescaped input"
    suggestion: "Avoid shell execution. Use execve() with explicit argument arrays, or sanitised posix_spawn."
    rationale: "Passing strings to system() invokes /bin/sh. User-controlled metacharacters execute arbitrary commands."
    safer_alternatives:
      - name: execve_direct
        example_file: examples/execve_usage.c

  - id: VVDN_SEC_006
    cert_id: MSC30-C
    functions: [rand, srand, drand48, random]
    cwe: CWE-338
    severity: 3
    warning: "Predictable pseudo-random number generator (PRNG) is cryptographically insecure"
    suggestion: "Use CSPRNG such as getrandom(), /dev/urandom, arc4random_buf(), or OpenSSL RAND_bytes()."
    rationale: "Standard rand() is a linear congruential generator with predictable state, allowing authentication bypass."
    safer_alternatives:
      - name: getrandom_csprng
        example_file: examples/csprng_usage.c

  - id: VVDN_SEC_007
    cert_id: MEM07-C
    functions: [memcpy, bcopy]
    cwe: CWE-120
    severity: 3
    warning: "Unchecked memory copy without boundary verification or potential memory overlap"
    suggestion: "Validate that destination buffer capacity exceeds byte count; use memmove() if memory regions overlap."
    rationale: "memcpy exhibits undefined behavior on overlapping memory regions and overflows unbounded destination buffers."
    safer_alternatives:
      - name: memmove_validated
        example_file: examples/memcpy_usage.c

  - id: VVDN_SEC_008
    cert_id: STR31-C
    functions: [strlen, wcslen]
    cwe: CWE-126
    severity: 2
    warning: "Unbounded string length inspection without maximum read bounds (Opt-in strict rule)"
    suggestion: "Use strnlen / wcsnlen with an explicit maximum buffer search limit."
    rationale: "strlen scans memory until a NUL byte is found. If non-terminated, it reads past allocated buffers."
    is_strict_only: true
    safer_alternatives:
      - name: strnlen_bounded
        example_file: examples/strnlen_usage.c

  - id: VVDN_SEC_009
    cert_id: FIO30-C
    functions: [printf, fprintf, vprintf, vfprintf, syslog]
    cwe: CWE-134
    severity: 5
    warning: "Potential format string vulnerability when format parameter is non-literal or user-controlled"
    suggestion: "Always supply a constant string literal format specifier (e.g. printf(\\"%s\\", str))."
    rationale: "Passing untrusted input directly as the format string allows memory inspection (%x/%s) and arbitrary writes (%n)."
    safer_alternatives:
      - name: constant_format_specifier
        example_file: examples/format_string_usage.c

  - id: VVDN_SEC_010
    cert_id: FIO34-C
    functions: [scanf, fscanf, sscanf, vscanf]
    cwe: CWE-120
    severity: 4
    warning: "Unbounded string extraction in scanf family without explicit buffer width constraints"
    suggestion: "Always include field width limits in format specifiers (e.g. %63s for 64-byte buffer) or use fgets."
    rationale: "Using %s in scanf without a width constraint writes arbitrary input until whitespace, overflowing stack memory."
    safer_alternatives:
      - name: bounded_scanf_width
        example_file: examples/scanf_bounded_usage.c
`;
