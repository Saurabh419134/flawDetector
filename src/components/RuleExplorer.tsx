import React, { useState } from 'react';
import { 
  BookOpen, 
  Code2, 
  FileCode, 
  Search, 
  ShieldAlert, 
  ExternalLink, 
  Copy, 
  Check, 
  Sliders, 
  Sparkles,
  FileCheck
} from 'lucide-react';
import { Rule, RuleBase } from '../types/scanner';
import { RULES_YAML_CONTENT } from '../data/rulesData';

interface RuleExplorerProps {
  ruleBase: RuleBase;
}

export const RuleExplorer: React.FC<RuleExplorerProps> = ({ ruleBase }) => {
  const [selectedRuleId, setSelectedRuleId] = useState<string>(ruleBase.rules[0]?.id || 'VVDN_SEC_001');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [viewMode, setViewMode] = useState<'cards' | 'yaml'>('cards');
  const [yamlContent, setYamlContent] = useState<string>(RULES_YAML_CONTENT);
  const [copied, setCopied] = useState<boolean>(false);

  const filteredRules = ruleBase.rules.filter((rule) => {
    if (!searchTerm) return true;
    const term = searchTerm.toLowerCase();
    return (
      rule.id.toLowerCase().includes(term) ||
      rule.cwe.toLowerCase().includes(term) ||
      rule.functions.some((f) => f.toLowerCase().includes(term)) ||
      rule.warning.toLowerCase().includes(term)
    );
  });

  const selectedRule = ruleBase.rules.find((r) => r.id === selectedRuleId) || ruleBase.rules[0];

  const handleCopyYaml = () => {
    navigator.clipboard.writeText(yamlContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div id="rule-explorer-view" className="max-w-7xl mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Top Banner */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <BookOpen className="w-5 h-5 text-red-400" />
            <h2 className="text-base font-bold text-white">Rule Knowledge Base & Schema Catalogue</h2>
            <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 font-mono">
              v{ruleBase.version}
            </span>
          </div>
          <p className="text-xs text-white/50 mt-1 font-mono">
            Standardized rules with explicit CVE/CWE taxonomy, CERT C standards, and remediation alternatives.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <div className="flex bg-[#18181f] rounded-lg p-0.5 border border-white/10 text-xs font-mono">
            <button
              onClick={() => setViewMode('cards')}
              className={`px-3 py-1.5 rounded-md font-medium transition cursor-pointer ${
                viewMode === 'cards' ? 'bg-red-600 text-white shadow-md shadow-red-950/40' : 'text-white/40 hover:text-white'
              }`}
            >
              Interactive Explorer
            </button>
            <button
              onClick={() => setViewMode('yaml')}
              className={`px-3 py-1.5 rounded-md font-medium transition cursor-pointer ${
                viewMode === 'yaml' ? 'bg-red-600 text-white shadow-md shadow-red-950/40' : 'text-white/40 hover:text-white'
              }`}
            >
              Raw rules.yaml
            </button>
          </div>
        </div>
      </div>

      {viewMode === 'cards' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left Rule List (4 cols) */}
          <div className="lg:col-span-4 bg-[#0f0f13] border border-white/10 rounded-xl overflow-hidden shadow-xl flex flex-col h-[650px]">
            <div className="p-3 border-b border-white/10 bg-[#141419]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-white/40" />
                <input
                  type="text"
                  placeholder="Filter rules, functions, CWE..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="w-full bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg pl-8 pr-3 py-1.5 focus:outline-none focus:border-red-500 font-mono"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-2 space-y-2">
              {filteredRules.map((rule) => {
                const isSelected = rule.id === selectedRuleId;
                return (
                  <div
                    key={rule.id}
                    onClick={() => setSelectedRuleId(rule.id)}
                    className={`p-3 rounded-lg border text-xs cursor-pointer transition ${
                      isSelected
                        ? 'bg-white/10 border-red-500/70 shadow-lg ring-1 ring-red-500/30'
                        : 'bg-[#0a0a0d] border-white/5 hover:border-white/15 hover:bg-white/[0.02]'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-red-300 text-xs">{rule.id}</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                        rule.severity === 5 ? 'bg-red-950/70 text-red-300 border border-red-500/30' :
                        rule.severity === 4 ? 'bg-amber-950/70 text-amber-300 border border-amber-500/30' :
                        'bg-yellow-950/70 text-yellow-300 border border-yellow-500/30'
                      }`}>
                        Level {rule.severity}
                      </span>
                    </div>

                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {rule.functions.map((fn) => (
                        <span key={fn} className="px-1.5 py-0.5 rounded bg-white/5 text-white/80 font-mono text-[10px] border border-white/5">
                          {fn}
                        </span>
                      ))}
                    </div>

                    <div className="mt-2 flex items-center justify-between text-[11px] text-white/40 font-mono">
                      <span className="font-semibold text-amber-400">{rule.cwe}</span>
                      <span>CERT: {rule.cert_id || 'N/A'}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Rule Detail & Safer Alternatives (8 cols) */}
          <div className="lg:col-span-8 bg-[#0f0f13] border border-white/10 rounded-xl p-5 shadow-xl space-y-4 overflow-y-auto h-[650px]">
            {selectedRule ? (
              <>
                {/* Header */}
                <div className="border-b border-white/10 pb-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center space-x-2">
                      <h3 className="text-base font-bold text-white font-mono">{selectedRule.id}</h3>
                      <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20 text-xs font-mono font-semibold">
                        {selectedRule.cwe}
                      </span>
                      {selectedRule.cert_id && (
                        <span className="px-2 py-0.5 rounded bg-white/5 text-white/70 border border-white/10 text-xs font-mono">
                          CERT: {selectedRule.cert_id}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-white/70 mt-1">{selectedRule.warning}</p>
                  </div>

                  <span className={`px-2.5 py-1 rounded text-xs font-mono font-bold ${
                    selectedRule.severity === 5 ? 'bg-red-950/70 text-red-300 border border-red-500/30' :
                    selectedRule.severity === 4 ? 'bg-amber-950/70 text-amber-300 border border-amber-500/30' :
                    'bg-yellow-950/70 text-yellow-300 border border-yellow-500/30'
                  }`}>
                    Severity Level {selectedRule.severity}
                  </span>
                </div>

                {/* Target Functions */}
                <div>
                  <h4 className="text-xs font-semibold text-white/50 uppercase tracking-wider mb-1.5 font-mono">Banned Target Functions:</h4>
                  <div className="flex flex-wrap gap-2">
                    {selectedRule.functions.map((fn) => (
                      <span key={fn} className="px-2.5 py-1 rounded-lg bg-[#08080a] border border-white/10 font-mono text-xs text-red-300 font-bold">
                        {fn}()
                      </span>
                    ))}
                  </div>
                </div>

                {/* Security Rationale */}
                <div className="p-3 bg-[#08080a] rounded-lg border border-white/5 space-y-1">
                  <h4 className="text-xs font-semibold text-white/90 flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                    Security Rationale & Threat Impact
                  </h4>
                  <p className="text-xs text-white/60 leading-relaxed">
                    {selectedRule.rationale || selectedRule.warning}
                  </p>
                </div>

                {/* Suggestion */}
                <div className="p-3 bg-emerald-950/20 border border-emerald-500/20 rounded-lg text-xs text-emerald-300 space-y-1">
                  <span className="font-semibold block">STQC Hardening Recommendation:</span>
                  <p>{selectedRule.suggestion}</p>
                </div>

                {/* Safer Alternatives Snippets */}
                <div>
                  <h4 className="text-xs font-semibold text-white/80 uppercase tracking-wider mb-2 flex items-center gap-1.5 font-mono">
                    <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
                    Safe Alternative Code Implementation
                  </h4>
                  <div className="space-y-3">
                    {selectedRule.safer_alternatives.map((alt, idx) => (
                      <div key={idx} className="bg-[#08080a] rounded-lg p-3 border border-white/10 space-y-2">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-red-300 font-mono">
                            Alternative: {alt.name}
                          </span>
                          {alt.exampleFile && (
                            <span className="text-[11px] text-white/40 font-mono">
                              File: {alt.exampleFile}
                            </span>
                          )}
                        </div>

                        {alt.description && (
                          <p className="text-xs text-white/60">{alt.description}</p>
                        )}

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                          {alt.unsafeCodeSnippet && (
                            <div>
                              <span className="text-[10px] text-red-400 font-semibold block mb-1 font-mono">Unsafe Pattern:</span>
                              <pre className="p-2 bg-red-950/20 border border-red-500/20 rounded-lg text-red-300 font-mono text-[11px] overflow-x-auto">
                                {alt.unsafeCodeSnippet}
                              </pre>
                            </div>
                          )}
                          {alt.safeCodeSnippet && (
                            <div>
                              <span className="text-[10px] text-emerald-400 font-semibold block mb-1 font-mono">Safe Hardened Pattern:</span>
                              <pre className="p-2 bg-emerald-950/20 border border-emerald-500/20 rounded-lg text-emerald-300 font-mono text-[11px] overflow-x-auto">
                                {alt.safeCodeSnippet}
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            ) : (
              <p className="text-white/40 text-xs">Select a rule from the left panel to inspect details.</p>
            )}
          </div>
        </div>
      ) : (
        /* Raw YAML View */
        <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl flex flex-col h-[650px] space-y-3">
          <div className="flex items-center justify-between border-b border-white/10 pb-2">
            <div className="flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-red-400" />
              <span className="text-xs font-mono font-semibold text-white/90">src/rules/rules.yaml</span>
            </div>
            <button
              onClick={handleCopyYaml}
              className="flex items-center gap-1.5 px-3 py-1 bg-white/5 hover:bg-white/10 text-white/80 rounded-lg text-xs transition cursor-pointer border border-white/10"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy YAML'}</span>
            </button>
          </div>
          <textarea
            value={yamlContent}
            onChange={(e) => setYamlContent(e.target.value)}
            className="flex-1 w-full bg-[#060608] text-white/80 font-mono text-xs p-3 rounded-lg border border-white/10 focus:outline-none focus:border-red-500 resize-none leading-relaxed"
            spellCheck={false}
          />
        </div>
      )}
    </div>
  );
};
