import React, { useState } from 'react';
import { Navbar } from './components/Navbar';
import { ScanView } from './components/ScanView';
import { DashboardView } from './components/DashboardView';
import { TraceabilityView } from './components/TraceabilityView';
import { RuleExplorer } from './components/RuleExplorer';
import { DocsView } from './components/DocsView';
import { CliSimulator } from './components/CliSimulator';
import { CodebaseBrowser } from './components/CodebaseBrowser';
import { INITIAL_RULE_BASE } from './data/rulesData';
import { ScanResult, SelfTestResult } from './types/scanner';
import { ShieldCheck, Lock, Award } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState<string>('scan');
  const [ruleBase, setRuleBase] = useState(INITIAL_RULE_BASE);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [selfTestResult, setSelfTestResult] = useState<SelfTestResult | null>(null);

  const handleRunSelfTestFromNav = () => {
    setActiveTab('traceability');
    // Trigger auto self-test if needed
  };

  return (
    <div className="min-h-screen bg-[#0a0a0b] text-[#e0e0e0] flex flex-col font-sans selection:bg-red-500/30 selection:text-white bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(120,30,30,0.12),rgba(255,255,255,0))]">
      {/* Top Navigation */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        scanResult={scanResult}
        ruleBase={ruleBase}
        onRunSelfTest={handleRunSelfTestFromNav}
      />

      {/* Main Tab Content */}
      <main className="flex-1 pb-12">
        {activeTab === 'scan' && (
          <ScanView
            ruleBase={ruleBase}
            scanResult={scanResult}
            setScanResult={setScanResult}
          />
        )}

        {activeTab === 'dashboard' && (
          <DashboardView
            scanResult={scanResult}
            ruleBase={ruleBase}
            onNavigateToScan={() => setActiveTab('scan')}
          />
        )}

        {activeTab === 'traceability' && (
          <TraceabilityView
            ruleBase={ruleBase}
            selfTestResult={selfTestResult}
            setSelfTestResult={setSelfTestResult}
          />
        )}

        {activeTab === 'rules' && (
          <RuleExplorer ruleBase={ruleBase} />
        )}

        {activeTab === 'codebase' && (
          <CodebaseBrowser />
        )}

        {activeTab === 'docs' && (
          <DocsView />
        )}

        {activeTab === 'cli' && (
          <CliSimulator
            ruleBase={ruleBase}
            onScanCompleted={(res) => setScanResult(res)}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-white/5 bg-[#0a0a0b]/80 backdrop-blur py-4 text-center text-xs text-white/40">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4 text-red-400" />
            <span className="font-semibold text-white/80">STQC-Aligned Banned Function Static Analysis Utility</span>
            <span className="text-white/20">•</span>
            <span className="text-white/50">C/C++ AST Engine</span>
          </div>
          <div className="flex items-center space-x-4 text-[11px] text-white/40 font-mono">
            <span>ISO/IEC TS 17960</span>
            <span>SEI CERT C</span>
            <span>MITRE CWE</span>
            <span className="text-emerald-400 font-mono px-1.5 py-0.5 rounded bg-emerald-950/40 border border-emerald-500/20">v1.0.0</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
