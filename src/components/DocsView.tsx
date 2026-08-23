import React, { useState } from 'react';
import { 
  FileText, 
  BookOpen, 
  Copy, 
  Check, 
  Download, 
  ShieldCheck,
  Code2
} from 'lucide-react';
import { 
  SRS_MARKDOWN, 
  TEST_PLAN_MARKDOWN, 
  TRACEABILITY_MATRIX_MARKDOWN, 
  USER_MANUAL_MARKDOWN, 
  README_MARKDOWN 
} from '../data/docsData';

interface DocItem {
  id: string;
  title: string;
  fileName: string;
  description: string;
  content: string;
}

const DOCS: DocItem[] = [
  {
    id: 'srs',
    title: 'SRS Specification',
    fileName: 'docs/SRS.md',
    description: 'Software Requirement Specification with STQC alignment & 1-5 severity scales',
    content: SRS_MARKDOWN,
  },
  {
    id: 'test_plan',
    title: 'Test Plan',
    fileName: 'docs/test_plan.md',
    description: 'STQC verification & validation strategy, AST false-positive guard, and test cases',
    content: TEST_PLAN_MARKDOWN,
  },
  {
    id: 'traceability',
    title: 'Traceability Matrix',
    fileName: 'docs/traceability_matrix.md',
    description: 'Bi-directional RTM mapping Rule ID to CERT C standards, CWEs, and Golden tests',
    content: TRACEABILITY_MATRIX_MARKDOWN,
  },
  {
    id: 'manual',
    title: 'User Manual',
    fileName: 'docs/user_manual.md',
    description: 'Operational manual, CLI flag specifications, and Excel/PDF reporting guidelines',
    content: USER_MANUAL_MARKDOWN,
  },
  {
    id: 'readme',
    title: 'README.md',
    fileName: 'README.md',
    description: 'Project overview, installation guide (pip install -e .), and compliance attestation',
    content: README_MARKDOWN,
  },
];

export const DocsView: React.FC = () => {
  const [selectedDocId, setSelectedDocId] = useState<string>('srs');
  const [copied, setCopied] = useState<boolean>(false);

  const currentDoc = DOCS.find((d) => d.id === selectedDocId) || DOCS[0];

  const handleCopy = () => {
    navigator.clipboard.writeText(currentDoc.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadMd = () => {
    const blob = new Blob([currentDoc.content], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = currentDoc.fileName.split('/').pop() || 'document.md';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div id="docs-view" className="max-w-7xl mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Top Banner */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <ShieldCheck className="w-5 h-5 text-red-400" />
            <h2 className="text-base font-bold text-white">STQC Compliance Documentation Suite</h2>
          </div>
          <p className="text-xs text-white/50 mt-1 font-mono">
            Formal audit-ready specifications, test plans, and bidirectional requirement traceability matrix.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleCopy}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-white/5 hover:bg-white/10 text-white/80 border border-white/10 rounded-lg text-xs font-mono font-medium transition cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy Markdown'}</span>
          </button>
          <button
            onClick={handleDownloadMd}
            className="flex items-center gap-1.5 px-3.5 py-1.5 bg-gradient-to-r from-red-600 to-red-700 hover:from-red-500 hover:to-red-600 text-white rounded-lg text-xs font-mono font-semibold shadow-lg shadow-red-950/50 transition cursor-pointer border border-red-500/30"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download .md</span>
          </button>
        </div>
      </div>

      {/* Document Selector Pills */}
      <div className="flex space-x-2 overflow-x-auto pb-1 scrollbar-none font-mono">
        {DOCS.map((doc) => {
          const isActive = doc.id === selectedDocId;
          return (
            <button
              key={doc.id}
              onClick={() => setSelectedDocId(doc.id)}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition cursor-pointer border ${
                isActive
                  ? 'bg-red-600 text-white border-red-500/60 shadow-lg shadow-red-950/50'
                  : 'bg-[#0f0f13] text-white/60 border-white/10 hover:text-white hover:bg-white/5'
              }`}
            >
              <FileText className={`w-3.5 h-3.5 ${isActive ? 'text-white' : 'text-white/40'}`} />
              <span>{doc.title}</span>
            </button>
          );
        })}
      </div>

      {/* Main Document Content Container */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-6 shadow-xl space-y-4">
        <div className="border-b border-white/10 pb-3 flex items-center justify-between">
          <div>
            <span className="font-mono text-xs text-red-300 font-bold">{currentDoc.fileName}</span>
            <p className="text-xs text-white/50 mt-0.5 font-mono">{currentDoc.description}</p>
          </div>
          <span className="px-2 py-0.5 rounded bg-[#18181f] text-white/50 text-[11px] font-mono border border-white/10">
            STQC / CERT-C Compliant
          </span>
        </div>

        <div className="bg-[#060608] p-5 rounded-lg border border-white/5 font-mono text-xs text-white/80 whitespace-pre-wrap leading-relaxed overflow-x-auto">
          {currentDoc.content}
        </div>
      </div>
    </div>
  );
};
