import JSZip from 'jszip';
import { saveAs } from 'file-saver';
import { PYTHON_REPO_FILES } from '../data/pythonRepoFiles';
import { RULES_YAML_CONTENT } from '../data/rulesData';
import { GOLDEN_FILES } from '../data/goldenFiles';
import { SRS_MARKDOWN, TEST_PLAN_MARKDOWN, TRACEABILITY_MATRIX_MARKDOWN, USER_MANUAL_MARKDOWN, README_MARKDOWN } from '../data/docsData';

export async function downloadFullPythonRepoZip(zipFileName = 'banned-scanner-stqc-package.zip') {
  const zip = new JSZip();
  const root = zip.folder('banned-scanner') || zip;

  // 1. Root configuration & Documentation
  root.file('pyproject.toml', PYTHON_REPO_FILES['pyproject.toml']);
  root.file('README.md', README_MARKDOWN);

  // 2. Docs directory
  const docsFolder = root.folder('docs');
  if (docsFolder) {
    docsFolder.file('SRS.md', SRS_MARKDOWN);
    docsFolder.file('test_plan.md', TEST_PLAN_MARKDOWN);
    docsFolder.file('traceability_matrix.md', TRACEABILITY_MATRIX_MARKDOWN);
    docsFolder.file('user_manual.md', USER_MANUAL_MARKDOWN);
  }

  // 3. Source directory
  const srcFolder = root.folder('src');
  if (srcFolder) {
    srcFolder.file('models.py', PYTHON_REPO_FILES['src/models.py']);
    srcFolder.file('cli.py', PYTHON_REPO_FILES['src/cli.py']);

    // Engine
    const engineFolder = srcFolder.folder('engine');
    if (engineFolder) {
      engineFolder.file('file_walker.py', PYTHON_REPO_FILES['src/engine/file_walker.py']);
      engineFolder.file('regex_scanner.py', PYTHON_REPO_FILES['src/engine/regex_scanner.py']);
      engineFolder.file('ast_scanner.py', PYTHON_REPO_FILES['src/engine/ast_scanner.py']);
    }

    // Rules
    const rulesFolder = srcFolder.folder('rules');
    if (rulesFolder) {
      rulesFolder.file('rules.yaml', RULES_YAML_CONTENT);
    }

    // Enrichment
    const enrichFolder = srcFolder.folder('enrichment');
    if (enrichFolder) {
      enrichFolder.file('enrich.py', PYTHON_REPO_FILES['src/enrichment/enrich.py']);
    }

    // Reporting
    const repFolder = srcFolder.folder('reporting');
    if (repFolder) {
      repFolder.file('excel_writer.py', PYTHON_REPO_FILES['src/reporting/excel_writer.py']);
      repFolder.file('pdf_writer.py', PYTHON_REPO_FILES['src/reporting/pdf_writer.py']);
      const tmplFolder = repFolder.folder('templates');
      if (tmplFolder) {
        tmplFolder.file('report.html', PYTHON_REPO_FILES['src/reporting/templates/report.html']);
      }
    }

    // Examples
    const examplesFolder = srcFolder.folder('examples');
    if (examplesFolder) {
      examplesFolder.file('strncpy_usage.c', `// Safer alternative for strcpy\n#include <string.h>\nvoid safe_copy(char *dest, const char *src, size_t n) {\n    strncpy(dest, src, n - 1);\n    dest[n - 1] = '\\0';\n}\n`);
      examplesFolder.file('snprintf_usage.c', `// Safer alternative for sprintf\n#include <stdio.h>\nvoid safe_format(char *dest, size_t size, int id) {\n    snprintf(dest, size, "RECORD_%d", id);\n}\n`);
      examplesFolder.file('mkstemp_usage.c', `// Safer alternative for tmpnam\n#include <stdlib.h>\n#include <unistd.h>\nint create_secure_temp(void) {\n    char template[] = "/tmp/secure_XXXXXX";\n    return mkstemp(template);\n}\n`);
      examplesFolder.file('execve_usage.c', `// Safer alternative for system()\n#include <unistd.h>\nvoid safe_exec(char *const args[]) {\n    char *const env[] = {NULL};\n    execve(args[0], args, env);\n}\n`);
      examplesFolder.file('csprng_usage.c', `// Safer alternative for rand()\n#include <sys/random.h>\nint get_secure_random(void *buf, size_t len) {\n    return getrandom(buf, len, 0);\n}\n`);
      examplesFolder.file('strtol_usage.c', `// Safer alternative for atoi()\n#include <stdlib.h>\n#include <errno.h>\nlong safe_to_long(const char *str, int *ok) {\n    char *endptr;\n    errno = 0;\n    long val = strtol(str, &endptr, 10);\n    if (errno != 0 || endptr == str) { *ok = 0; return 0; }\n    *ok = 1;\n    return val;\n}\n`);
    }
  }

  // 4. Tests and Golden Files
  const testsFolder = root.folder('tests');
  if (testsFolder) {
    testsFolder.file('test_scanner.py', PYTHON_REPO_FILES['tests/test_scanner.py']);
    const goldenFolder = testsFolder.folder('golden');
    if (goldenFolder) {
      for (const gf of GOLDEN_FILES) {
        goldenFolder.file(gf.name, gf.content);
      }
    }
  }

  const content = await zip.generateAsync({ type: 'blob' });
  saveAs(content, zipFileName);
}
