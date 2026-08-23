export interface GoldenFileItem {
  id: string;
  name: string;
  category: 'vulnerable' | 'clean' | 'negative_ast_test';
  description: string;
  content: string;
  expectedViolationsCount: number; // expected violations in standard mode
  expectedStrictViolationsCount: number; // in strict mode (with strlen)
}

export const GOLDEN_FILES: GoldenFileItem[] = [
  {
    id: 'vuln_service',
    name: 'vulnerable_network_service.c',
    category: 'vulnerable',
    description: 'Legacy telemetry dispatcher containing buffer overflows, command injection, insecure PRNG, and atoi flaws',
    expectedViolationsCount: 8,
    expectedStrictViolationsCount: 10,
    content: `/*
 * VVDN Industrial IoT Telemetry Dispatcher - Legacy C Source
 * WARNING: Intentionally vulnerable for STQC Static Analysis Testing
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_PAYLOAD 512

void process_client_request(const char *raw_packet, const char *auth_token) {
    char local_buffer[128];
    char command_str[256];
    char temp_file_path[L_tmpnam];
    
    // [VVDN_SEC_001] Insecure unbounded string copy
    strcpy(local_buffer, raw_packet);
    
    // [VVDN_SEC_001] Unbounded string concatenation
    strcat(local_buffer, "_PROCESSED");
    
    // [VVDN_SEC_003] Insecure silent string-to-integer conversion
    int port_number = atoi(raw_packet + 4);
    
    // [VVDN_SEC_006] Cryptographically weak random session token
    int session_id = rand();
    
    // [VVDN_SEC_004] TOCTOU race temporary file creation
    char *tname = tmpnam(temp_file_path);
    FILE *fp = fopen(tname, "w+");
    if (fp) {
        fprintf(fp, "Session: %d, Port: %d\\n", session_id, port_number);
        fclose(fp);
    }
    
    // [VVDN_SEC_001] Insecure sprintf formatting into bounded array
    sprintf(command_str, "logger -t IoT_Dispatch 'Client on port %d'", port_number);
    
    // [VVDN_SEC_005] Shell execution vulnerable to command injection
    system(command_str);
    
    // [VVDN_SEC_002] Heap allocation without NULL validation
    char *packet_cache = (char *)malloc(MAX_PAYLOAD);
    packet_cache[0] = local_buffer[0];
    
    // Strict mode check: strlen unbounded memory inspection
    size_t packet_len = strlen(raw_packet);
    if (packet_len > 0) {
        printf("Packet processed length: %zu\\n", packet_len);
    }
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process_client_request(argv[1], "AUTH_KEY");
    }
    return 0;
}
`,
  },
  {
    id: 'vuln_memory',
    name: 'memory_controller.c',
    category: 'vulnerable',
    description: 'Hardware driver module with raw memcpy, gets(), realloc(), and unverified format strings',
    expectedViolationsCount: 5,
    expectedStrictViolationsCount: 6,
    content: `/*
 * Embedded Firmware Memory Streamer
 * Intentionally contains unsafe memory handling and deprecated functions
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct PacketHeader {
    unsigned int id;
    unsigned int length;
    char payload[64];
};

void handle_packet_ingress() {
    char user_input_line[128];
    struct PacketHeader header;
    
    // [VVDN_SEC_001] gets is catastrophically unsafe (CWE-120/CWE-242)
    gets(user_input_line);
    
    // [VVDN_SEC_007] Unchecked memory copy without boundary verification
    memcpy(header.payload, user_input_line, 128);
    
    // [VVDN_SEC_002] Realloc without NULL check
    char *dynamic_stream = (char *)malloc(1024);
    dynamic_stream = (char *)realloc(dynamic_stream, 2048);
    
    // [VVDN_SEC_009] Format string vulnerability
    printf(user_input_line);
    
    // [VVDN_SEC_010] Unbounded scanf width
    char tag_buffer[16];
    scanf("%s", tag_buffer);
}
`,
  },
  {
    id: 'safe_daemon',
    name: 'hardened_secure_daemon.c',
    category: 'clean',
    description: 'Hardened STQC-compliant C source code utilizing safer alternatives, bounded memory, and CSPRNG',
    expectedViolationsCount: 0,
    expectedStrictViolationsCount: 0,
    content: `/*
 * STQC-Aligned Hardened Production Daemon
 * Fully compliant with CERT C and ISO/IEC TS 17960
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/random.h>
#include <fcntl.h>

#define BUFFER_CAPACITY 128

int process_secure_transaction(const char *input_text) {
    char bounded_dest[BUFFER_CAPACITY];
    char temp_template[] = "/tmp/secure_trans_XXXXXX";
    
    // SAFE: Bounded copy with explicit NUL termination
    strncpy(bounded_dest, input_text, sizeof(bounded_dest) - 1);
    bounded_dest[sizeof(bounded_dest) - 1] = '\\0';
    
    // SAFE: Strict string-to-long validation with endptr & errno
    char *endptr = NULL;
    errno = 0;
    long transaction_id = strtol(bounded_dest, &endptr, 10);
    if (errno != 0 || endptr == bounded_dest) {
        return -1; // Invalid numeric conversion
    }
    
    // SAFE: CSPRNG kernel entropy
    uint32_t session_nonce = 0;
    if (getrandom(&session_nonce, sizeof(session_nonce), 0) != sizeof(session_nonce)) {
        return -1;
    }
    
    // SAFE: Atomic file descriptor with 0600 permissions
    int secure_fd = mkstemp(temp_template);
    if (secure_fd < 0) {
        return -1;
    }
    
    // SAFE: snprintf with guaranteed bounds
    char log_entry[256];
    snprintf(log_entry, sizeof(log_entry), "TX_ID: %ld, NONCE: %u\\n", transaction_id, session_nonce);
    write(secure_fd, log_entry, strnlen(log_entry, sizeof(log_entry)));
    close(secure_fd);
    unlink(temp_template);
    
    // SAFE: Checked dynamic allocation
    char *verified_buffer = (char *)malloc(BUFFER_CAPACITY);
    if (verified_buffer == NULL) {
        return -1; // Handled OOM
    }
    free(verified_buffer);
    
    // SAFE: Constant format specifier
    printf("%s", "[SECURE_DAEMON] Transaction recorded safely.\\n");
    return 0;
}

int main(void) {
    return process_secure_transaction("1002394");
}
`,
  },
  {
    id: 'ast_negative_test',
    name: 'comments_and_strings_traps.c',
    category: 'negative_ast_test',
    description: 'Negative test file: Banned names appear ONLY in comments and string literals. Regex will trigger false positives, but AST correctly flags 0 findings!',
    expectedViolationsCount: 0,
    expectedStrictViolationsCount: 0,
    content: `/*
 * STQC AST Disambiguation Test Case
 * Purpose: Ensure libclang / lexical AST scanner produces ZERO false positives
 * when banned keywords exist solely inside comments, string constants, or identifiers.
 */
#include <stdio.h>
#include <stdlib.h>

// RULE: Do not use strcpy(dest, src) because it is unsafe!
// Also avoid strcat, sprintf, system, and gets.
/*
 * Block comment mentioning banned functions:
 * tmpnam, rand, malloc, atoi, realloc
 */

void test_string_literals_only(void) {
    // String literals must NOT be flagged as function calls
    const char *warning_msg = "Critical error: strcpy failed in legacy module";
    const char *doc_ref = "Use snprintf instead of sprintf or system() shell";
    const char *log_text = "Generated by tmpnam helper routine";
    
    // Variable identifier containing substring
    int system_status_code = 0;
    int rand_seed_value = 100;
    int malloc_counter = 5;
    
    // Valid safe print of string literal containing banned names
    puts(warning_msg);
    puts(doc_ref);
    puts(log_text);
    
    if (system_status_code == 0 && rand_seed_value > 0) {
        printf("%s\\n", "AST parser successfully ignored all comment & literal traps!");
    }
}

int main(void) {
    test_string_literals_only();
    return 0;
}
`,
  },
];
