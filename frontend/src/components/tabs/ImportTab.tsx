import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface ImportTabProps {
  activeTab: ActiveTab;
  handleImportNmap: (...args: any[]) => any;
  handleImportSubdomains: (...args: any[]) => any;
  importError: string;
  importNmapText: string;
  importSubdomainsText: string;
  nmapImportResult: main.NmapImportResult | null;
  selectedWorkspaceID: number | null;
  setImportNmapFile: React.Dispatch<React.SetStateAction<File | null>>;
  setImportNmapText: React.Dispatch<React.SetStateAction<string>>;
  setImportSubdomainsFile: React.Dispatch<React.SetStateAction<File | null>>;
  setImportSubdomainsText: React.Dispatch<React.SetStateAction<string>>;
  subdomainImportResult: main.SubdomainImportResult | null;
}

export function ImportTab({ activeTab, handleImportNmap, handleImportSubdomains, importError, importNmapText, importSubdomainsText, nmapImportResult, selectedWorkspaceID, setImportNmapFile, setImportNmapText, setImportSubdomainsFile, setImportSubdomainsText, subdomainImportResult }: ImportTabProps) {
  return (
    <>
      {activeTab === 'import' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h2 className="text-sm font-bold">Import External Tool Output</h2>
            <p className="text-xs text-slate-400">Import Nmap XML (-oX) and newline-delimited subdomain lists (subfinder, amass) into local history. Results are stored and can be assigned to workspaces.</p>
          </div>

          {/* Nmap XML Import */}
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold">Nmap XML Import</h3>
            <div className="space-y-3">
              <label className="block text-xs text-slate-400">File or Paste XML</label>
              <input
                type="file"
                accept=".xml"
                onChange={(e) => e.target.files?.[0] && setImportNmapFile(e.target.files[0])}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500"
              />
              <textarea
                value={importNmapText}
                onChange={(e) => setImportNmapText(e.target.value)}
                placeholder="Or paste Nmap XML content here..."
                rows={6}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500 font-mono text-[11px]"
              />
              <div className="flex flex-wrap gap-2">
                <button onClick={() => handleImportNmap(false)} className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500">Import to Default</button>
                {selectedWorkspaceID && (
                  <button onClick={() => handleImportNmap(true)} className="rounded-lg border border-emerald-600 bg-slate-800 px-4 py-2 text-sm font-semibold text-emerald-300 hover:bg-emerald-950/20">Import to Selected Workspace</button>
                )}
              </div>
              {importError && <p className="text-rose-400 text-xs">{importError}</p>}
            </div>
            {nmapImportResult && (
              <div className="mt-4 rounded-lg bg-slate-950 p-3 space-y-1 text-xs">
                <div className="font-semibold text-slate-200">Import Result</div>
                <div className="grid grid-cols-4 gap-2 text-slate-300">
                  <span>Hosts processed: <strong>{nmapImportResult.hostsProcessed}</strong></span>
                  <span>Hosts up: <strong>{nmapImportResult.hostsUp}</strong></span>
                  <span>Open ports: <strong>{nmapImportResult.portsFound}</strong></span>
                  <span>Web endpoints: <strong>{nmapImportResult.webEndpointsFound}</strong></span>
                </div>
                {nmapImportResult.errors?.length && <p className="mt-2 text-rose-400">Errors: {nmapImportResult.errors.join('; ')}</p>}
              </div>
            )}
          </div>

          {/* Subdomain Import */}
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold">Subdomain List Import</h3>
            <p className="text-xs text-slate-400">Import newline-delimited subdomains (e.g., from subfinder, amass). Each line: subdomain.example.com</p>
            <div className="space-y-3">
              <label className="block text-xs text-slate-400">File or Paste List</label>
              <input
                type="file"
                accept=".txt"
                onChange={(e) => e.target.files?.[0] && setImportSubdomainsFile(e.target.files[0])}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500"
              />
              <textarea
                value={importSubdomainsText}
                onChange={(e) => setImportSubdomainsText(e.target.value)}
                placeholder="Or paste subdomains here (one per line)..."
                rows={6}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500 font-mono text-[11px]"
              />
              <div className="flex flex-wrap gap-2">
                <button onClick={() => handleImportSubdomains(false)} className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500">Import to Default</button>
                {selectedWorkspaceID && (
                  <button onClick={() => handleImportSubdomains(true)} className="rounded-lg border border-emerald-600 bg-slate-800 px-4 py-2 text-sm font-semibold text-emerald-300 hover:bg-emerald-950/20">Import to Selected Workspace</button>
                )}
              </div>
              {importError && <p className="text-rose-400 text-xs">{importError}</p>}
            </div>
            {subdomainImportResult && (
              <div className="mt-4 rounded-lg bg-slate-950 p-3 space-y-1 text-xs">
                <div className="font-semibold text-slate-200">Import Result</div>
                <div className="grid grid-cols-4 gap-2 text-slate-300">
                  <span>Loaded: <strong>{subdomainImportResult.subdomainsLoaded}</strong></span>
                  <span>Duplicates removed: <strong>{subdomainImportResult.duplicatesRemoved}</strong></span>
                  <span>Invalid entries: <strong>{subdomainImportResult.invalidEntries}</strong></span>
                </div>
                {subdomainImportResult.errors?.length && <p className="mt-2 text-rose-400">Errors: {subdomainImportResult.errors.join('; ')}</p>}
              </div>
            )}
          </div>
        </div>
      )}

    </>
  );
}
