import React, { useState } from 'react';
import { FolderGit2, FileCode, Copy, Check, Download, Layers, ShieldCheck } from 'lucide-react';
import { PYTHON_REPO_FILES } from '../data/pythonRepoFiles';
import { downloadFullPythonRepoZip } from '../reporting/exportZip';

export const CodebaseBrowser: React.FC = () => {
  const fileKeys = Object.keys(PYTHON_REPO_FILES);
  const [selectedFile, setSelectedFile] = useState<string>(fileKeys[0] || 'pyproject.toml');
  const [copied, setCopied] = useState<boolean>(false);

  const currentContent = PYTHON_REPO_FILES[selectedFile] || '';

  const handleCopy = () => {
    navigator.clipboard.writeText(currentContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div id="codebase-browser-view" className="max-w-7xl mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Header Banner */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <FolderGit2 className="w-5 h-5 text-red-400" />
            <h2 className="text-base font-bold text-white">Scaffolded Python Codebase Architecture</h2>
          </div>
          <p className="text-xs text-white/50 mt-1 font-mono">
            Complete, production-ready Python 3.11 codebase with <code>pyproject.toml</code>, libclang AST engine, tests, and reporting writers.
          </p>
        </div>

        <button
          onClick={() => downloadFullPythonRepoZip()}
          className="flex items-center gap-1.5 px-4 py-2 bg-gradient-to-r from-red-600 to-red-700 hover:from-red-500 hover:to-red-600 text-white rounded-lg text-xs font-semibold shadow-lg shadow-red-950/50 transition cursor-pointer border border-red-500/30 font-mono"
        >
          <Download className="w-4 h-4" />
          <span>Download Whole Repo (ZIP)</span>
        </button>
      </div>

      {/* Explorer Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* File Tree Left (4 cols) */}
        <div className="lg:col-span-4 bg-[#0f0f13] border border-white/10 rounded-xl overflow-hidden shadow-xl flex flex-col h-[650px]">
          <div className="p-3 border-b border-white/10 bg-[#141419] flex items-center justify-between">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5 font-mono">
              <Layers className="w-4 h-4 text-red-400" />
              banned-scanner/ File Tree
            </span>
            <span className="text-[11px] text-white/40 font-mono">{fileKeys.length} Files</span>
          </div>

          <div className="flex-1 overflow-y-auto p-2 space-y-1 font-mono text-xs">
            {fileKeys.map((filePath) => {
              const isSelected = filePath === selectedFile;
              return (
                <button
                  key={filePath}
                  onClick={() => setSelectedFile(filePath)}
                  className={`w-full text-left px-3 py-2 rounded-lg flex items-center gap-2 transition cursor-pointer ${
                    isSelected
                      ? 'bg-red-500/10 text-red-300 border border-red-500/30 font-semibold shadow-sm'
                      : 'text-white/60 hover:text-white hover:bg-white/5 border border-transparent'
                  }`}
                >
                  <FileCode className={`w-3.5 h-3.5 ${isSelected ? 'text-red-400' : 'text-white/40'}`} />
                  <span className="truncate">{filePath}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* File Viewer Right (8 cols) */}
        <div className="lg:col-span-8 bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl flex flex-col h-[650px] space-y-3">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <div className="flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-red-400" />
              <span className="font-mono text-xs font-bold text-white">{selectedFile}</span>
            </div>
            <button
              onClick={handleCopy}
              className="flex items-center gap-1.5 px-3 py-1 bg-white/5 hover:bg-white/10 text-white/80 rounded-lg text-xs transition cursor-pointer border border-white/10 font-mono"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy File Content'}</span>
            </button>
          </div>

          <pre className="flex-1 bg-[#060608] p-4 rounded-lg border border-white/5 font-mono text-xs text-white/80 overflow-auto leading-relaxed">
            {currentContent}
          </pre>
        </div>
      </div>
    </div>
  );
};
