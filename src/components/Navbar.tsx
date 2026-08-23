import React from 'react';
import { 
  ShieldCheck, 
  Terminal, 
  FileSpreadsheet, 
  FileText, 
  Download, 
  PlayCircle, 
  BookOpen, 
  SlidersHorizontal,
  FolderGit2,
  CheckCircle2,
  AlertTriangle
} from 'lucide-react';
import { ScanResult, RuleBase } from '../types/scanner';
import { generateExcelReport } from '../reporting/exportExcel';
import { generatePdfReport } from '../reporting/exportPdf';
import { downloadFullPythonRepoZip } from '../reporting/exportZip';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  scanResult: ScanResult | null;
  ruleBase: RuleBase;
  onRunSelfTest: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  scanResult,
  ruleBase,
  onRunSelfTest,
}) => {
  const tabs = [
    { id: 'scan', label: 'Scanner & Editor', icon: SlidersHorizontal },
    { id: 'dashboard', label: 'Audit Dashboard', icon: ShieldCheck },
    { id: 'traceability', label: 'Traceability & Self-Test', icon: CheckCircle2 },
    { id: 'rules', label: 'Rule Knowledge Base', icon: BookOpen },
    { id: 'codebase', label: 'Python Repo Files', icon: FolderGit2 },
    { id: 'docs', label: 'STQC Docs & SRS', icon: FileText },
    { id: 'cli', label: 'CLI Simulator', icon: Terminal },
  ];

  return (
    <header id="main-header" className="bg-[#0f0f12]/90 backdrop-blur-md border-b border-white/10 text-white sticky top-0 z-40 shadow-xl">
      {/* Top Banner with STQC Alignment and Quick Actions */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center space-x-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-red-500 to-red-800 flex items-center justify-center shadow-lg shadow-red-950/50 border border-red-400/30">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <h1 className="font-bold text-base tracking-tight text-white flex items-center gap-2">
                Banned Function Scanner
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-red-500/10 text-red-400 border border-red-500/20 font-mono font-semibold uppercase tracking-wider">
                  STQC Aligned
                </span>
              </h1>
            </div>
            <p className="text-xs text-white/50 font-mono text-[11px]">
              Static Analysis Utility • C/C++ AST Engine • Rulebase v{ruleBase.version}
            </p>
          </div>
        </div>

        {/* Action Controls: Downloads and Self-Test */}
        <div className="flex items-center flex-wrap gap-2">
          <button
            id="btn-nav-selftest"
            onClick={onRunSelfTest}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-white/5 hover:bg-white/10 text-white/90 border border-white/10 rounded-lg text-xs font-medium transition cursor-pointer hover:border-white/20"
            title="Execute STQC Golden Assertion Test Suite"
          >
            <PlayCircle className="w-3.5 h-3.5 text-red-400" />
            <span>Run Self-Test</span>
          </button>

          {scanResult && (
            <>
              <button
                id="btn-nav-export-xlsx"
                onClick={() => generateExcelReport(scanResult, ruleBase)}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-emerald-950/40 hover:bg-emerald-900/60 text-emerald-300 border border-emerald-500/30 rounded-lg text-xs font-medium transition cursor-pointer"
                title="Download 4-Sheet Excel Workbook (CWE-1236 Protected)"
              >
                <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                <span>Export XLSX</span>
              </button>

              <button
                id="btn-nav-export-pdf"
                onClick={() => generatePdfReport(scanResult, ruleBase)}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-red-950/40 hover:bg-red-900/60 text-red-300 border border-red-500/30 rounded-lg text-xs font-medium transition cursor-pointer"
                title="Download STQC Paginated Audit PDF"
              >
                <FileText className="w-3.5 h-3.5 text-red-400" />
                <span>Export PDF</span>
              </button>
            </>
          )}

          <button
            id="btn-nav-download-repo"
            onClick={() => downloadFullPythonRepoZip()}
            className="flex items-center gap-1.5 px-3.5 py-1.5 bg-gradient-to-r from-red-600 to-red-700 hover:from-red-500 hover:to-red-600 text-white rounded-lg text-xs font-semibold shadow-lg shadow-red-950/40 transition cursor-pointer border border-red-500/30"
            title="Download full Python 3.11 scaffolded repository as ZIP"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Python Repo (ZIP)</span>
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <nav id="nav-tabs-bar" className="max-w-7xl mx-auto px-4 sm:px-6 flex space-x-1.5 overflow-x-auto border-t border-white/5 scrollbar-none py-1.5">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              id={`nav-tab-${tab.id}`}
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap transition cursor-pointer ${
                isActive
                  ? 'bg-white/10 text-white border border-white/20 shadow-sm'
                  : 'text-white/50 hover:text-white/90 hover:bg-white/[0.04]'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-red-400' : 'text-white/40'}`} />
              <span>{tab.label}</span>
              {tab.id === 'dashboard' && scanResult && scanResult.summary.totalFindings > 0 && (
                <span className="ml-1 px-1.5 py-0.2 rounded-full bg-red-500/20 text-red-300 text-[10px] font-mono border border-red-500/30">
                  {scanResult.summary.totalFindings}
                </span>
              )}
            </button>
          );
        })}
      </nav>
    </header>
  );
};
