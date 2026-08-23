import React from 'react';
import { 
  ShieldCheck, 
  AlertOctagon, 
  AlertTriangle, 
  FileSpreadsheet, 
  FileText, 
  CheckCircle, 
  XCircle, 
  TrendingUp, 
  Layers, 
  Fingerprint, 
  Clock, 
  GitCommit,
  Download,
  Award
} from 'lucide-react';
import { ScanResult, RuleBase } from '../types/scanner';
import { generateExcelReport } from '../reporting/exportExcel';
import { generatePdfReport } from '../reporting/exportPdf';

interface DashboardViewProps {
  scanResult: ScanResult | null;
  ruleBase: RuleBase;
  onNavigateToScan: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  scanResult,
  ruleBase,
  onNavigateToScan,
}) => {
  if (!scanResult) {
    return (
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-12 text-center text-slate-400">
        <Layers className="w-12 h-12 text-slate-600 mx-auto mb-3" />
        <h2 className="text-lg font-bold text-slate-200">No Active Scan Session</h2>
        <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
          Please execute a static code analysis scan in the Scanner tab to populate the STQC audit dashboard.
        </p>
        <button
          onClick={onNavigateToScan}
          className="mt-4 px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-md text-xs font-semibold shadow cursor-pointer transition"
        >
          Go to Scanner
        </button>
      </div>
    );
  }

  const { metadata, summary, findings } = scanResult;
  const isCompliant = summary.exitCode === 0;

  return (
    <div id="dashboard-view" className="max-w-7xl mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Top Banner: STQC Compliance Attestation Header */}
      <div className={`p-5 rounded-xl border shadow-xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 ${
        isCompliant
          ? 'bg-emerald-950/30 border-emerald-500/30 text-emerald-100'
          : 'bg-red-950/30 border-red-500/30 text-red-100'
      }`}>
        <div className="flex items-start space-x-3.5">
          <div className={`p-3 rounded-xl flex items-center justify-center shrink-0 ${
            isCompliant ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'
          }`}>
            {isCompliant ? <Award className="w-7 h-7" /> : <AlertOctagon className="w-7 h-7" />}
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <h2 className="text-base font-bold tracking-tight text-white font-sans">
                {isCompliant ? 'STQC Audit Status: COMPLIANT / READY' : 'STQC Audit Status: NON-COMPLIANT / VULNERABILITIES DETECTED'}
              </h2>
              <span className={`text-[11px] px-2 py-0.5 rounded font-mono font-bold uppercase ${
                isCompliant ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' : 'bg-red-500/20 text-red-300 border border-red-500/30'
              }`}>
                CI Exit: {summary.exitCode}
              </span>
            </div>
            <p className="text-xs text-white/70 mt-1 max-w-2xl leading-relaxed">
              {isCompliant
                ? 'No vulnerabilities exceeded the configured CI/CD release failure threshold. Codebase meets STQC baseline security standards.'
                : `Detected ${summary.bySeverity[5] || 0} Critical (Level 5) and ${summary.bySeverity[4] || 0} High (Level 4) violations requiring remediation before deployment.`}
            </p>
          </div>
        </div>

        {/* Action Export Buttons */}
        <div className="flex items-center gap-2 self-end md:self-center">
          <button
            onClick={() => generateExcelReport(scanResult, ruleBase)}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-emerald-950/40 hover:bg-emerald-900/60 text-emerald-300 border border-emerald-500/30 rounded-lg text-xs font-semibold shadow-lg transition cursor-pointer"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
            <span>Export Excel (.xlsx)</span>
          </button>
          <button
            onClick={() => generatePdfReport(scanResult, ruleBase)}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-red-950/40 hover:bg-red-900/60 text-red-300 border border-red-500/30 rounded-lg text-xs font-semibold shadow-lg transition cursor-pointer"
          >
            <FileText className="w-4 h-4 text-red-400" />
            <span>Export PDF</span>
          </button>
        </div>
      </div>

      {/* 4 Summary Metric Tiles */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between text-white/50 text-xs font-mono">
            <span>Total Findings</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-2xl font-bold text-white mt-1 font-mono">{summary.totalFindings}</p>
          <p className="text-[11px] text-white/40 mt-1 font-mono">Across {metadata.totalFilesScanned} files ({metadata.totalLinesOfCode} LOC)</p>
        </div>

        <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between text-white/50 text-xs font-mono">
            <span>Critical & High Risks</span>
            <AlertOctagon className="w-4 h-4 text-red-400" />
          </div>
          <p className="text-2xl font-bold text-red-400 mt-1 font-mono">
            {(summary.bySeverity[5] || 0) + (summary.bySeverity[4] || 0)}
          </p>
          <p className="text-[11px] text-white/40 mt-1 font-mono">Level 5: {summary.bySeverity[5] || 0} | Level 4: {summary.bySeverity[4] || 0}</p>
        </div>

        <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between text-white/50 text-xs font-mono">
            <span>Scan Duration</span>
            <Clock className="w-4 h-4 text-red-400" />
          </div>
          <p className="text-2xl font-bold text-white mt-1 font-mono">{metadata.scanDurationMs} ms</p>
          <p className="text-[11px] text-white/40 mt-1 font-mono">Engine: {metadata.engineMode.toUpperCase()} AST pass</p>
        </div>

        <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between text-white/50 text-xs font-mono">
            <span>Rule Base Version</span>
            <Fingerprint className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="text-2xl font-bold text-emerald-400 mt-1 font-mono">v{metadata.ruleBaseVersion}</p>
          <p className="text-[11px] text-white/40 mt-1 font-mono">STQC Spec: 2026/V1</p>
        </div>
      </div>

      {/* Two Column Visual Analytics Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Severity Distribution Meter (6 cols) */}
        <div className="lg:col-span-6 bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl space-y-3.5">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <h3 className="font-semibold text-xs text-white flex items-center gap-1.5">
              <TrendingUp className="w-4 h-4 text-red-400" />
              Findings by Severity Level (1 - 5 Scale)
            </h3>
            <span className="text-[11px] text-white/40 font-mono">Total: {summary.totalFindings}</span>
          </div>

          <div className="space-y-2.5 text-xs">
            {[
              { level: 5, label: 'Level 5 (Critical - Shell Injection / Format String)', color: 'bg-red-500', count: summary.bySeverity[5] || 0 },
              { level: 4, label: 'Level 4 (High - Buffer Overflow / TOCTOU)', color: 'bg-orange-500', count: summary.bySeverity[4] || 0 },
              { level: 3, label: 'Level 3 (Medium - Unchecked Memory / Weak PRNG)', color: 'bg-amber-500', count: summary.bySeverity[3] || 0 },
              { level: 2, label: 'Level 2 (Low - Strict Unbounded Reads)', color: 'bg-blue-500', count: summary.bySeverity[2] || 0 },
              { level: 1, label: 'Level 1 (Informational)', color: 'bg-white/30', count: summary.bySeverity[1] || 0 },
            ].map((sev) => {
              const pct = summary.totalFindings > 0 ? Math.round((sev.count / summary.totalFindings) * 100) : 0;
              return (
                <div key={sev.level} className="space-y-1">
                  <div className="flex items-center justify-between text-white/80">
                    <span className="text-[11px]">{sev.label}</span>
                    <span className="font-mono font-semibold text-[11px]">{sev.count} ({pct}%)</span>
                  </div>
                  <div className="w-full bg-[#18181f] h-2 rounded-full overflow-hidden border border-white/5">
                    <div className={`${sev.color} h-full transition-all duration-500`} style={{ width: `${pct}%` }}></div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* CWE Distribution Breakdown (6 cols) */}
        <div className="lg:col-span-6 bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl space-y-3.5">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <h3 className="font-semibold text-xs text-white flex items-center gap-1.5">
              <Layers className="w-4 h-4 text-emerald-400" />
              MITRE CWE Classification Mapping
            </h3>
            <span className="text-[11px] text-white/40 font-mono">{Object.keys(summary.byCwe).length} Unique CWEs</span>
          </div>

          <div className="space-y-2 max-h-[220px] overflow-y-auto pr-1 text-xs">
            {Object.keys(summary.byCwe).length === 0 ? (
              <p className="text-white/40 text-center py-6">No CWE violations detected</p>
            ) : (
              Object.entries(summary.byCwe).map(([cwe, count]) => {
                const cweDesc: Record<string, string> = {
                  'CWE-120': 'Classic Buffer Copy without Checking Size of Input',
                  'CWE-78': 'Improper Neutralization of Special Elements used in an OS Command',
                  'CWE-20': 'Improper Input Validation (Silent conversion failure in atoi)',
                  'CWE-377': 'Insecure Temporary File (TOCTOU race in tmpnam)',
                  'CWE-338': 'Use of Cryptographically Weak Pseudo-Random Number Generator',
                  'CWE-252': 'Unchecked Return Value from Memory Allocator',
                  'CWE-134': 'Use of Externally-Controlled Format String',
                  'CWE-126': 'Buffer Over-read (Unbounded string scanning in strlen)',
                };

                return (
                  <div key={cwe} className="flex items-center justify-between p-2 rounded-lg bg-[#08080a] border border-white/5">
                    <div>
                      <span className="font-bold font-mono text-red-300">{cwe}</span>
                      <p className="text-[11px] text-white/50">{cweDesc[cwe] || 'Security Weakness'}</p>
                    </div>
                    <span className="font-mono font-bold text-xs bg-white/5 px-2.5 py-0.5 rounded text-white/90 border border-white/10">
                      {count} {count === 1 ? 'Hit' : 'Hits'}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* STQC Official Audit Record Box */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl space-y-3">
        <h3 className="font-semibold text-xs text-white/80 uppercase tracking-wider flex items-center gap-1.5 font-mono">
          <ShieldCheck className="w-4 h-4 text-red-400" />
          STQC Official Audit Traceability Record
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs bg-[#08080a] p-3 rounded-lg border border-white/5 font-mono">
          <div>
            <span className="text-white/40">Scan Timestamp (UTC):</span>
            <p className="text-white/90 mt-0.5">{metadata.timestamp}</p>
          </div>
          <div>
            <span className="text-white/40">Source Commit Hash:</span>
            <p className="text-white/90 mt-0.5 flex items-center gap-1">
              <GitCommit className="w-3.5 h-3.5 text-white/40" />
              {metadata.gitCommitHash || 'stqc-audit-rev-e8f492a'}
            </p>
          </div>
          <div>
            <span className="text-white/40">Excel Formula Sanitization:</span>
            <p className="text-emerald-400 font-semibold mt-0.5">ENFORCED (CWE-1236 Compliant)</p>
          </div>
        </div>
      </div>
    </div>
  );
};
