import React, { useState, useEffect, useRef } from 'react';
import { 
  Play, 
  Upload, 
  FileCode, 
  AlertCircle, 
  ShieldAlert, 
  CheckCircle2, 
  Info, 
  Copy, 
  Check, 
  ExternalLink,
  Code2,
  Sparkles,
  Zap,
  FolderArchive,
  FileArchive,
  Layers,
  RefreshCw,
  Trash2,
  FileCheck
} from 'lucide-react';
import { Finding, RuleBase, ScanResult, SeverityLevel } from '../types/scanner';
import { GOLDEN_FILES } from '../data/goldenFiles';
import { ClientScanEngine } from '../engine/clientScanner';
import { extractFilesFromZip, isCSourceFile, generateDemoCodebaseZip, ExtractedSourceFile } from '../utils/zipHandler';

interface ScanViewProps {
  ruleBase: RuleBase;
  scanResult: ScanResult | null;
  setScanResult: (result: ScanResult) => void;
  onScanTriggered?: () => void;
}

interface LoadedFileItem {
  path: string;
  name: string;
  content: string;
  source: 'golden' | 'uploaded-single' | 'zip';
}

export const ScanView: React.FC<ScanViewProps> = ({
  ruleBase,
  scanResult,
  setScanResult,
  onScanTriggered,
}) => {
  // Loaded file set (supports multiple files from ZIP or single files)
  const [loadedFiles, setLoadedFiles] = useState<LoadedFileItem[]>([
    {
      path: GOLDEN_FILES[0].name,
      name: GOLDEN_FILES[0].name,
      content: GOLDEN_FILES[0].content,
      source: 'golden',
    }
  ]);
  const [activeFilePath, setActiveFilePath] = useState<string>(GOLDEN_FILES[0].name);
  const [activeZipName, setActiveZipName] = useState<string | null>(null);

  // Scan configurations
  const [engineMode, setEngineMode] = useState<'hybrid' | 'ast' | 'regex'>('hybrid');
  const [strictMode, setStrictMode] = useState<boolean>(false);
  const [failOnSeverity, setFailOnSeverity] = useState<number>(4);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isUnpackingZip, setIsUnpackingZip] = useState<boolean>(false);

  // UI & Filter state
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [fileFilter, setFileFilter] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [copiedCodeId, setCopiedCodeId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<{ text: string; type: 'info' | 'success' | 'warning' } | null>(null);
  const [isDragOver, setIsDragOver] = useState<boolean>(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Get active file object
  const currentFile = loadedFiles.find((f) => f.path === activeFilePath) || loadedFiles[0];
  const sourceCode = currentFile ? currentFile.content : '';

  // Core scan runner (supports scanning all loaded files or a subset)
  const runScanOnFiles = async (filesToScan: LoadedFileItem[], autoSelectFirst = true) => {
    if (filesToScan.length === 0) return;
    setIsScanning(true);
    try {
      const engine = new ClientScanEngine(ruleBase);
      const inputPayload = filesToScan.map((f) => ({
        path: f.path,
        content: f.content,
      }));

      const result = await engine.scanFiles(inputPayload, {
        engineMode,
        strictMode,
        failOnSeverity,
        sourceDir: activeZipName ? `/workspace/${activeZipName}` : '/workspace/src',
      });

      setScanResult(result);

      if (autoSelectFirst && result.findings.length > 0) {
        setSelectedFinding(result.findings[0]);
        // Also sync active file view with the first finding
        setActiveFilePath(result.findings[0].filePath);
      } else if (result.findings.length === 0) {
        setSelectedFinding(null);
      }

      if (onScanTriggered) onScanTriggered();
    } finally {
      setIsScanning(false);
    }
  };

  // Run initial scan on mount
  useEffect(() => {
    runScanOnFiles(loadedFiles, true);
  }, []);

  // Handle switching Golden sample files
  const handleSampleChange = (id: string) => {
    const sample = GOLDEN_FILES.find((f) => f.id === id);
    if (sample) {
      const newItem: LoadedFileItem = {
        path: sample.name,
        name: sample.name,
        content: sample.content,
        source: 'golden',
      };
      setLoadedFiles([newItem]);
      setActiveFilePath(sample.name);
      setActiveZipName(null);
      setFileFilter('ALL');
      setStatusMessage({ text: `Loaded sample fixture: ${sample.name}`, type: 'info' });
      runScanOnFiles([newItem], true);
    }
  };

  // Handle Drag & Drop / File Input
  const processUploadedFile = async (file: File) => {
    const fileName = file.name;
    const isZip = fileName.toLowerCase().endsWith('.zip') || file.type === 'application/zip' || file.type === 'application/x-zip-compressed';

    if (isZip) {
      setIsUnpackingZip(true);
      setStatusMessage({ text: `Unpacking ZIP archive "${fileName}"...`, type: 'info' });
      try {
        const extracted: ExtractedSourceFile[] = await extractFilesFromZip(file);
        if (extracted.length === 0) {
          setStatusMessage({
            text: `No C/C++ source files (.c, .h, .cpp) found in ${fileName}.`,
            type: 'warning',
          });
          setIsUnpackingZip(false);
          return;
        }

        const newItems: LoadedFileItem[] = extracted.map((ef) => ({
          path: ef.path,
          name: ef.name,
          content: ef.content,
          source: 'zip',
        }));

        setLoadedFiles(newItems);
        setActiveZipName(fileName);
        setActiveFilePath(newItems[0].path);
        setFileFilter('ALL');
        setStatusMessage({
          text: `Successfully extracted ${newItems.length} C/C++ files from ${fileName}. Running full analysis...`,
          type: 'success',
        });

        await runScanOnFiles(newItems, true);
      } catch (err: any) {
        console.error('Error unzipping:', err);
        setStatusMessage({
          text: `Failed to unpack ZIP archive: ${err.message || 'Corrupted file'}`,
          type: 'warning',
        });
      } finally {
        setIsUnpackingZip(false);
      }
    } else if (isCSourceFile(fileName)) {
      // Single C/C++ Source File
      const reader = new FileReader();
      reader.onload = async (ev) => {
        const text = ev.target?.result as string;
        if (text !== undefined) {
          const newItem: LoadedFileItem = {
            path: fileName,
            name: fileName,
            content: text,
            source: 'uploaded-single',
          };
          setLoadedFiles([newItem]);
          setActiveFilePath(fileName);
          setActiveZipName(null);
          setFileFilter('ALL');
          setStatusMessage({ text: `Loaded source file: ${fileName}`, type: 'success' });
          await runScanOnFiles([newItem], true);
        }
      };
      reader.readAsText(file);
    } else {
      setStatusMessage({
        text: `Unsupported format "${fileName}". Please upload a .c, .h, .cpp file or a .zip archive.`,
        type: 'warning',
      });
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      processUploadedFile(file);
    }
    // Reset file input
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  // Drag & drop handlers
  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    const files = e.dataTransfer.files;
    if (files && files.length > 0) {
      processUploadedFile(files[0]);
    }
  };

  // 1-Click Load Demo ZIP
  const handleLoadDemoZip = async () => {
    setIsUnpackingZip(true);
    setStatusMessage({ text: 'Generating and loading demo firmware codebase ZIP...', type: 'info' });
    try {
      const demoZipBlob = await generateDemoCodebaseZip();
      const extracted = await extractFilesFromZip(demoZipBlob);
      const newItems: LoadedFileItem[] = extracted.map((ef) => ({
        path: ef.path,
        name: ef.name,
        content: ef.content,
        source: 'zip',
      }));

      setLoadedFiles(newItems);
      setActiveZipName('firmware_project.zip');
      setActiveFilePath(newItems[0].path);
      setFileFilter('ALL');
      setStatusMessage({
        text: `Loaded demo codebase ZIP (4 files: network_service.c, memory_controller.c, hardened_auth.c, common.h)`,
        type: 'success',
      });
      await runScanOnFiles(newItems, true);
    } catch (err: any) {
      console.error(err);
      setStatusMessage({ text: `Failed to load demo ZIP: ${err.message}`, type: 'warning' });
    } finally {
      setIsUnpackingZip(false);
    }
  };

  // Copy code snippet helper
  const handleCopyCode = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCodeId(id);
    setTimeout(() => setCopiedCodeId(null), 2000);
  };

  // Filter findings based on severity, search term, and active file
  const allFindings = scanResult?.findings || [];
  const filteredFindings = allFindings.filter((f) => {
    if (fileFilter !== 'ALL' && f.filePath !== fileFilter) return false;
    if (severityFilter !== 'ALL' && f.severity.toString() !== severityFilter) return false;
    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      return (
        f.functionName.toLowerCase().includes(term) ||
        f.cwe.toLowerCase().includes(term) ||
        f.warning.toLowerCase().includes(term) ||
        f.ruleId.toLowerCase().includes(term) ||
        f.filePath.toLowerCase().includes(term)
      );
    }
    return true;
  });

  // Calculate per-file finding counts
  const findingsPerFileMap = new Map<string, number>();
  for (const f of allFindings) {
    findingsPerFileMap.set(f.filePath, (findingsPerFileMap.get(f.filePath) || 0) + 1);
  }

  const getSeverityBadge = (level: SeverityLevel) => {
    switch (level) {
      case 5:
        return <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-red-950/70 text-red-300 border border-red-500/30">Critical (5)</span>;
      case 4:
        return <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-amber-950/70 text-amber-300 border border-amber-500/30">High (4)</span>;
      case 3:
        return <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-yellow-950/70 text-yellow-300 border border-yellow-500/30">Medium (3)</span>;
      case 2:
        return <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-blue-950/70 text-blue-300 border border-blue-500/30">Low (2)</span>;
      default:
        return <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-white/5 text-white/50 border border-white/10">Info (1)</span>;
    }
  };

  const codeLines = sourceCode.split('\n');

  return (
    <div 
      id="scan-workspace" 
      className="max-w-7xl mx-auto px-4 sm:px-6 py-4 space-y-4"
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      {/* Hidden file input supporting .zip and C sources */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".zip,.c,.h,.cpp,.hpp,.cc,.cxx,.C,.H"
        onChange={handleFileInputChange}
        className="hidden"
      />

      {/* Drag & Drop Visual Overlay */}
      {isDragOver && (
        <div className="fixed inset-0 z-50 bg-[#0a0a0b]/90 backdrop-blur-sm border-2 border-dashed border-red-500 flex flex-col items-center justify-center p-6 pointer-events-none">
          <FolderArchive className="w-16 h-16 text-red-400 animate-bounce mb-4" />
          <h3 className="text-xl font-bold text-white font-mono">Drop ZIP Archive or C/C++ Source File Here</h3>
          <p className="text-sm text-white/60 mt-1 font-mono">
            Automatically extracts, indexes, and scans all files against STQC banned rules
          </p>
        </div>
      )}

      {/* Top Streamlined Header & Upload Actions */}
      <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-4 shadow-xl space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Target File / ZIP and Upload Trigger Buttons */}
          <div className="flex items-center flex-wrap gap-2.5">
            {/* Direct Upload ZIP or Source Button */}
            <button
              id="btn-upload-zip-source"
              onClick={() => fileInputRef.current?.click()}
              disabled={isUnpackingZip || isScanning}
              className="flex items-center gap-2 px-3.5 py-1.5 bg-gradient-to-r from-red-600 to-red-700 hover:from-red-500 hover:to-red-600 text-white rounded-lg text-xs font-semibold shadow-md shadow-red-950/40 transition cursor-pointer border border-red-500/30 font-mono disabled:opacity-50"
            >
              {isUnpackingZip ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Upload className="w-3.5 h-3.5" />
              )}
              <span>Upload ZIP / Source</span>
            </button>

            {/* Quick Demo ZIP Button */}
            <button
              id="btn-demo-zip"
              onClick={handleLoadDemoZip}
              disabled={isUnpackingZip || isScanning}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-white/5 hover:bg-white/10 text-white/80 border border-white/10 rounded-lg text-xs font-medium transition cursor-pointer hover:border-white/20 font-mono"
              title="Load a sample multi-file C firmware project in ZIP format"
            >
              <FolderArchive className="w-3.5 h-3.5 text-amber-400" />
              <span>Load Demo ZIP</span>
            </button>

            {/* Sample Golden Dropdown */}
            <div className="flex items-center space-x-1.5 text-xs">
              <span className="text-white/40 font-mono text-[11px]">or Sample:</span>
              <select
                id="sample-file-select"
                value={activeZipName ? 'zip-loaded' : activeFilePath}
                onChange={(e) => {
                  if (e.target.value !== 'zip-loaded') {
                    const found = GOLDEN_FILES.find((g) => g.name === e.target.value);
                    if (found) handleSampleChange(found.id);
                  }
                }}
                className="bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-red-500 font-mono max-w-[200px] truncate"
              >
                {activeZipName && (
                  <option value="zip-loaded">
                    📦 {activeZipName} ({loadedFiles.length} files)
                  </option>
                )}
                {GOLDEN_FILES.map((sample) => (
                  <option key={sample.id} value={sample.name}>
                    {sample.name} ({sample.category === 'vulnerable' ? 'Vulnerable' : 'Clean'})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Engine Mode, Strict Mode & Re-Scan Trigger */}
          <div className="flex items-center flex-wrap gap-2.5 text-xs">
            {/* Engine Selector */}
            <div className="flex items-center space-x-1">
              <span className="text-white/40 font-mono text-[11px]">Engine:</span>
              <div className="flex bg-[#18181f] rounded-lg p-0.5 border border-white/10 font-mono">
                {(['hybrid', 'ast', 'regex'] as const).map((mode) => (
                  <button
                    key={mode}
                    id={`btn-engine-${mode}`}
                    onClick={() => {
                      setEngineMode(mode);
                    }}
                    className={`px-2 py-0.5 rounded text-[11px] uppercase transition cursor-pointer ${
                      engineMode === mode 
                        ? 'bg-red-600 text-white font-bold shadow-sm' 
                        : 'text-white/40 hover:text-white'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>

            {/* Strict Toggle */}
            <label className="flex items-center space-x-1.5 cursor-pointer text-white/70 hover:text-white transition">
              <input
                id="toggle-strict-mode"
                type="checkbox"
                checked={strictMode}
                onChange={(e) => setStrictMode(e.target.checked)}
                className="rounded bg-[#18181f] border-white/20 text-red-600 focus:ring-0 focus:ring-offset-0 w-3.5 h-3.5 accent-red-600"
              />
              <span className="text-xs font-mono">--strict</span>
            </label>

            {/* CI Threshold */}
            <select
              id="select-fail-severity"
              value={failOnSeverity}
              onChange={(e) => setFailOnSeverity(Number(e.target.value))}
              className="bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg px-2 py-1 focus:outline-none focus:border-red-500 font-mono"
            >
              <option value={5}>Fail &ge;5 (Crit)</option>
              <option value={4}>Fail &ge;4 (High)</option>
              <option value={3}>Fail &ge;3 (Med)</option>
              <option value={2}>Fail &ge;2 (Low)</option>
            </select>

            {/* Execute Scan Button */}
            <button
              id="btn-trigger-scan"
              onClick={() => runScanOnFiles(loadedFiles, false)}
              disabled={isScanning}
              className="flex items-center gap-1.5 px-3.5 py-1.5 bg-white/10 hover:bg-white/20 text-white rounded-lg text-xs font-semibold shadow transition cursor-pointer disabled:opacity-50 border border-white/15 font-mono"
            >
              {isScanning ? <Zap className="w-3.5 h-3.5 animate-spin text-red-400" /> : <Play className="w-3.5 h-3.5 fill-current text-red-400" />}
              <span>{isScanning ? 'Scanning...' : loadedFiles.length > 1 ? `Scan All (${loadedFiles.length} files)` : 'Scan File'}</span>
            </button>
          </div>
        </div>

        {/* Status / Feedback Banner if present */}
        {statusMessage && (
          <div className={`p-2 rounded-lg text-xs flex items-center justify-between gap-2 font-mono ${
            statusMessage.type === 'success' 
              ? 'bg-emerald-950/30 text-emerald-300 border border-emerald-500/20' 
              : statusMessage.type === 'warning'
              ? 'bg-amber-950/30 text-amber-300 border border-amber-500/20'
              : 'bg-white/5 text-white/70 border border-white/10'
          }`}>
            <div className="flex items-center space-x-2">
              {statusMessage.type === 'success' ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              ) : statusMessage.type === 'warning' ? (
                <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              ) : (
                <Info className="w-3.5 h-3.5 text-red-400 shrink-0" />
              )}
              <span>{statusMessage.text}</span>
            </div>
            <button
              onClick={() => setStatusMessage(null)}
              className="text-white/40 hover:text-white text-xs px-1"
            >
              &times;
            </button>
          </div>
        )}

        {/* Multi-File Codebase Switcher Bar (when ZIP or multiple files are loaded) */}
        {loadedFiles.length > 1 && (
          <div className="pt-2 border-t border-white/5 flex items-center justify-between flex-wrap gap-2">
            <div className="flex items-center space-x-2 overflow-x-auto scrollbar-none py-0.5">
              <span className="text-[11px] font-mono text-white/40 flex items-center gap-1 shrink-0">
                <FolderArchive className="w-3.5 h-3.5 text-red-400" />
                <span>Files in Archive ({loadedFiles.length}):</span>
              </span>

              {loadedFiles.map((file) => {
                const isActive = file.path === activeFilePath;
                const violationCount = findingsPerFileMap.get(file.path) || 0;
                return (
                  <button
                    key={file.path}
                    onClick={() => {
                      setActiveFilePath(file.path);
                    }}
                    className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono whitespace-nowrap transition cursor-pointer border ${
                      isActive
                        ? 'bg-red-500/15 text-red-300 border-red-500/40 shadow-sm font-semibold'
                        : 'bg-[#18181f] text-white/60 border-white/10 hover:text-white hover:bg-white/5'
                    }`}
                  >
                    <FileCode className="w-3 h-3" />
                    <span>{file.name}</span>
                    {violationCount > 0 ? (
                      <span className="px-1.5 py-0.1 rounded text-[9px] bg-red-950 text-red-300 border border-red-500/30">
                        {violationCount}
                      </span>
                    ) : (
                      <span className="px-1 py-0.1 rounded text-[9px] bg-emerald-950/60 text-emerald-400 border border-emerald-500/20">
                        0
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            <div className="text-[11px] font-mono text-white/40">
              Total LOC: {loadedFiles.reduce((acc, f) => acc + f.content.split('\n').length, 0)}
            </div>
          </div>
        )}
      </div>

      {/* Main Workspace Split: Code Editor (Left 7 cols) & Findings / Remedies (Right 5 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* LEFT: Code View & Violation Markers (7 cols) */}
        <div className="lg:col-span-7 bg-[#0f0f13] border border-white/10 rounded-xl overflow-hidden shadow-xl flex flex-col h-[650px]">
          {/* Header */}
          <div className="bg-[#141419] px-4 py-2.5 border-b border-white/10 flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-red-400" />
              <span className="font-mono text-xs text-white/90 font-semibold">{activeFilePath}</span>
              <span className="text-[11px] text-white/40 font-mono">({codeLines.length} lines)</span>
            </div>
            <div className="flex items-center space-x-3 text-[11px] text-white/50 font-mono">
              {findingsPerFileMap.has(activeFilePath) && (
                <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                  (findingsPerFileMap.get(activeFilePath) || 0) > 0
                    ? 'bg-red-950/60 text-red-300 border border-red-500/30'
                    : 'bg-emerald-950/60 text-emerald-300 border border-emerald-500/30'
                }`}>
                  {(findingsPerFileMap.get(activeFilePath) || 0)} Violations
                </span>
              )}
              <div className="flex items-center space-x-1.5">
                <span>AST Engine</span>
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
              </div>
            </div>
          </div>

          {/* Interactive Code Container with line numbers and violation highlights */}
          <div className="flex-1 overflow-auto font-mono text-xs text-white/80 bg-[#060608] p-2 select-text">
            {codeLines.map((lineText, idx) => {
              const lineNum = idx + 1;
              const matchingFindings = (scanResult?.findings || []).filter(
                (f) => f.filePath === activeFilePath && f.line === lineNum
              );
              const hasViolation = matchingFindings.length > 0;
              const isSelectedLine = selectedFinding?.filePath === activeFilePath && selectedFinding?.line === lineNum;

              return (
                <div
                  key={lineNum}
                  onClick={() => {
                    if (hasViolation) setSelectedFinding(matchingFindings[0]);
                  }}
                  className={`flex items-start group py-0.5 px-1.5 rounded transition ${
                    isSelectedLine
                      ? 'bg-red-950/60 border-l-2 border-red-500'
                      : hasViolation
                      ? 'bg-red-950/20 border-l-2 border-red-500/70 cursor-pointer hover:bg-red-950/40'
                      : 'hover:bg-white/[0.02]'
                  }`}
                >
                  <span className={`w-9 shrink-0 text-right pr-3 select-none text-[11px] ${
                    hasViolation ? 'text-red-400 font-bold' : 'text-white/30'
                  }`}>
                    {lineNum}
                  </span>
                  <div className="flex-1 overflow-x-auto whitespace-pre">
                    <span>{lineText}</span>
                    {hasViolation && (
                      <span className="ml-3 inline-flex items-center gap-1 px-1.5 py-0.2 rounded text-[10px] bg-red-950/80 text-red-200 border border-red-500/40 font-mono">
                        <AlertCircle className="w-3 h-3 text-red-400" />
                        <span>Banned: {matchingFindings.map((f) => f.functionName).join(', ')} ({matchingFindings[0].cwe})</span>
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Editor Footer / Info */}
          <div className="bg-[#0f0f13] px-4 py-2 border-t border-white/5 text-[11px] text-white/40 flex items-center justify-between font-mono">
            <span>Click any highlighted line to inspect security rationale</span>
            <span className="text-white/30">Mode: {engineMode.toUpperCase()}</span>
          </div>
        </div>

        {/* RIGHT: Findings List & Remediation Panel (5 cols) */}
        <div className="lg:col-span-5 flex flex-col space-y-4 h-[650px]">
          {/* Top Panel: Findings List */}
          <div className="bg-[#0f0f13] border border-white/10 rounded-xl overflow-hidden flex flex-col flex-1 shadow-xl">
            {/* Findings Header & Filters */}
            <div className="bg-[#141419] p-3 border-b border-white/10 space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                  <h3 className="font-semibold text-xs text-white">
                    Violations ({filteredFindings.length} / {scanResult?.summary.totalFindings || 0})
                  </h3>
                </div>
                {scanResult && (
                  <span className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded ${
                    scanResult.summary.exitCode === 0 ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-500/30' : 'bg-red-950/60 text-red-300 border border-red-500/30'
                  }`}>
                    CI Exit: {scanResult.summary.exitCode}
                  </span>
                )}
              </div>

              {/* Multi-Filters: File, Search, Severity */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5 text-xs font-mono">
                {/* Search */}
                <input
                  type="text"
                  placeholder="Filter fn, cwe..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg px-2 py-1 focus:outline-none focus:border-red-500"
                />

                {/* File Scope Filter */}
                <select
                  value={fileFilter}
                  onChange={(e) => setFileFilter(e.target.value)}
                  className="bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg px-2 py-1 focus:outline-none focus:border-red-500 truncate"
                >
                  <option value="ALL">All Files ({allFindings.length})</option>
                  {loadedFiles.map((f) => (
                    <option key={f.path} value={f.path}>
                      {f.name} ({findingsPerFileMap.get(f.path) || 0})
                    </option>
                  ))}
                </select>

                {/* Severity Filter */}
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="bg-[#18181f] text-white/90 text-xs border border-white/15 rounded-lg px-2 py-1 focus:outline-none focus:border-red-500"
                >
                  <option value="ALL">All Severities</option>
                  <option value="5">Lvl 5 (Crit)</option>
                  <option value="4">Lvl 4 (High)</option>
                  <option value="3">Lvl 3 (Med)</option>
                  <option value="2">Lvl 2 (Low)</option>
                </select>
              </div>
            </div>

            {/* Findings Scroll Area */}
            <div className="flex-1 overflow-y-auto p-2 space-y-2">
              {filteredFindings.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center p-6 text-center text-white/40">
                  <CheckCircle2 className="w-10 h-10 text-emerald-400 mb-2" />
                  <p className="font-semibold text-xs text-white">Zero Banned Function Violations</p>
                  <p className="text-[11px] text-white/40 mt-1 max-w-xs font-mono">
                    No banned or deprecated APIs match the active criteria in this scope.
                  </p>
                </div>
              ) : (
                filteredFindings.map((finding) => {
                  const isSelected = selectedFinding?.id === finding.id;
                  return (
                    <div
                      key={finding.id}
                      onClick={() => {
                        setSelectedFinding(finding);
                        // Jump to file if different
                        if (finding.filePath !== activeFilePath) {
                          setActiveFilePath(finding.filePath);
                        }
                      }}
                      className={`p-2.5 rounded-lg border text-xs cursor-pointer transition ${
                        isSelected
                          ? 'bg-white/10 border-red-500/70 shadow-lg ring-1 ring-red-500/30'
                          : 'bg-[#0a0a0d] border-white/5 hover:border-white/15 hover:bg-white/[0.03]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center space-x-2">
                          <code className="font-bold text-red-300 font-mono text-xs">{finding.functionName}()</code>
                          <span className="text-[11px] text-white/40 font-mono">({finding.cwe})</span>
                        </div>
                        {getSeverityBadge(finding.severity)}
                      </div>

                      {/* File Path Indicator */}
                      <div className="mt-1 flex items-center gap-1 text-[10px] text-white/50 font-mono">
                        <FileCode className="w-3 h-3 text-red-400" />
                        <span className="truncate">{finding.filePath}:{finding.line}</span>
                      </div>

                      <p className="text-[11px] text-white/70 mt-1.5 line-clamp-2 leading-relaxed">
                        {finding.warning}
                      </p>

                      <div className="mt-2 pt-1.5 border-t border-white/5 flex items-center justify-between text-[10px] text-white/40 font-mono">
                        <span>Rule: {finding.ruleId}</span>
                        <span>CERT: {finding.certId}</span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Bottom Panel: Selected Finding Remediation & Safer Alternative */}
          {selectedFinding && (
            <div className="bg-[#0f0f13] border border-white/10 rounded-xl p-3.5 shadow-xl flex flex-col space-y-2.5 overflow-hidden">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <Sparkles className="w-4 h-4 text-emerald-400" />
                  <h4 className="font-semibold text-xs text-white font-mono">
                    Remediation: {selectedFinding.functionName}()
                  </h4>
                </div>
                <span className="text-[10px] font-mono text-white/50 bg-white/5 px-2 py-0.5 rounded border border-white/10">
                  {selectedFinding.fingerprint.substring(0, 10)}
                </span>
              </div>

              {/* Suggestion Text */}
              <div className="p-2 bg-emerald-950/20 border border-emerald-500/20 rounded-lg text-emerald-300 text-xs leading-relaxed font-mono">
                <strong>Suggested Fix:</strong> {selectedFinding.suggestion}
              </div>

              {/* Code Alternative Snippets */}
              {selectedFinding.saferAlternatives.length > 0 && (
                <div className="space-y-2">
                  {selectedFinding.saferAlternatives.slice(0, 1).map((alt, idx) => (
                    <div key={idx} className="bg-[#08080a] rounded-lg p-2.5 border border-white/10 space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-mono">
                        <span className="font-semibold text-red-300 flex items-center gap-1">
                          <Code2 className="w-3.5 h-3.5" />
                          Alternative: {alt.name}
                        </span>
                        {alt.safeCodeSnippet && (
                          <button
                            onClick={() => handleCopyCode(alt.safeCodeSnippet!, `alt-${idx}`)}
                            className="flex items-center gap-1 text-[11px] text-white/50 hover:text-white transition cursor-pointer"
                          >
                            {copiedCodeId === `alt-${idx}` ? (
                              <Check className="w-3 h-3 text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                            <span>{copiedCodeId === `alt-${idx}` ? 'Copied' : 'Copy'}</span>
                          </button>
                        )}
                      </div>

                      {alt.safeCodeSnippet && (
                        <pre className="bg-[#040405] p-2 rounded text-[11px] font-mono text-emerald-300 overflow-x-auto border border-white/5">
                          {alt.safeCodeSnippet}
                        </pre>
                      )}

                      {alt.docsUrl && (
                        <a
                          href={alt.docsUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-white/50 hover:text-white/90 hover:underline pt-0.5 font-mono"
                        >
                          <span>SEI CERT C / MITRE Reference Documentation</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
