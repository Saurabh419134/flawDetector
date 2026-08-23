import JSZip from 'jszip';

export interface ExtractedSourceFile {
  path: string;
  name: string;
  content: string;
  size: number;
}

const SUPPORTED_EXTENSIONS = ['.c', '.h', '.cpp', '.hpp', '.cc', '.cxx', '.c++', '.h++'];

/**
 * Checks if a file path is a supported C/C++ source or header file
 */
export function isCSourceFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return SUPPORTED_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

/**
 * Extracts all C/C++ source code files from an uploaded ZIP archive
 */
export async function extractFilesFromZip(zipBlobOrFile: Blob | File): Promise<ExtractedSourceFile[]> {
  const zip = new JSZip();
  const loadedZip = await zip.loadAsync(zipBlobOrFile);
  const extractedFiles: ExtractedSourceFile[] = [];

  const filePromises: Promise<void>[] = [];

  loadedZip.forEach((relativePath, zipEntry) => {
    // Skip directories and metadata/hidden files
    if (zipEntry.dir) return;
    if (relativePath.includes('__MACOSX/') || relativePath.startsWith('.') || relativePath.includes('/.')) return;

    if (isCSourceFile(relativePath)) {
      const promise = zipEntry.async('string').then((content) => {
        const pathParts = relativePath.split('/');
        const name = pathParts[pathParts.length - 1];
        extractedFiles.push({
          path: relativePath,
          name,
          content,
          size: content.length,
        });
      });
      filePromises.push(promise);
    }
  });

  await Promise.all(filePromises);

  // Sort files logically by path
  extractedFiles.sort((a, b) => a.path.localeCompare(b.path));

  return extractedFiles;
}

/**
 * Creates a sample demo ZIP archive with a realistic C/C++ embedded codebase
 * containing multiple files for immediate 1-click test demonstration.
 */
export async function generateDemoCodebaseZip(): Promise<Blob> {
  const zip = new JSZip();
  const root = zip.folder('firmware_project') || zip;

  root.file(
    'src/network_service.c',
    `/* Network Listener & Gateway Module */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

void handle_client_request(const char *user_input) {
    char session_buffer[128];
    char cmd_buffer[256];

    // BANNED: strcpy allows unbounded buffer overflow (CWE-120)
    strcpy(session_buffer, user_input);

    // BANNED: sprintf lacks bounds checking (CWE-134)
    sprintf(cmd_buffer, "ping -c 1 %s", session_buffer);

    // BANNED: system spawns a subshell with root privilege risk (CWE-78)
    system(cmd_buffer);
}

int generate_session_token(void) {
    // BANNED: rand() is cryptographically insecure (CWE-338)
    return rand();
}
`
  );

  root.file(
    'src/memory_controller.c',
    `/* Memory & IO Control Module */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_config_file(const char *path) {
    // BANNED: tmpnam creates race condition (CWE-377)
    char *temp_file = tmpnam(NULL);

    char num_buf[32] = "4096";
    // BANNED: atoi has no overflow detection (CWE-190)
    int max_bytes = atoi(num_buf);

    // BANNED: gets has zero boundary enforcement (CWE-242)
    char line[64];
    // gets(line);
}
`
  );

  root.file(
    'src/hardened_auth.c',
    `/* Hardened Authentication Module (Compliant) */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/random.h>

int safe_authenticate(const char *username, size_t user_len) {
    char safe_user[64];

    // SAFE: strncpy with explicit null termination
    strncpy(safe_user, username, sizeof(safe_user) - 1);
    safe_user[sizeof(safe_user) - 1] = '\\0';

    unsigned int secure_token = 0;
    // SAFE: CSPRNG via getrandom
    getrandom(&secure_token, sizeof(secure_token), 0);

    return (secure_token != 0);
}
`
  );

  root.file(
    'include/common.h',
    `#ifndef COMMON_H
#define COMMON_H

#define MAX_BUFFER_LEN 512
#define FIRMWARE_VERSION "3.4.1-rc2"

void handle_client_request(const char *user_input);
int generate_session_token(void);
void process_config_file(const char *path);
int safe_authenticate(const char *username, size_t user_len);

#endif
`
  );

  return await zip.generateAsync({ type: 'blob' });
}
