import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { AssetTreeBranch } from '../AssetTreeBranch';
import { AssetTreeNode } from '../../assetTree';
import { ActiveTab } from '../../lib/nav';

export interface AssetTreeTabProps {
  activeTab: ActiveTab;
  assetTreeExpanded: Set<string>;
  assetTreeNodes: AssetTreeNode[];
  assetTreeQuery: string;
  assetTreeSelected: AssetTreeNode | null;
  expandAllAssetTree: (...args: any[]) => any;
  exportAssetTreeJSON: (...args: any[]) => any;
  exportAssetTreePNG: (...args: any[]) => any;
  exportAssetTreeSVG: (...args: any[]) => any;
  historyEntries: main.HistoryEntry[];
  selectAssetTreeNode: (...args: any[]) => any;
  setAssetTreeExpanded: React.Dispatch<React.SetStateAction<Set<string>>>;
  setAssetTreeQuery: React.Dispatch<React.SetStateAction<string>>;
  setFindingDrawerHistoryId: React.Dispatch<React.SetStateAction<number | null>>;
  setFindingDrawerId: React.Dispatch<React.SetStateAction<string | null>>;
  toggleAssetTreeNode: (...args: any[]) => any;
}

export function AssetTreeTab({ activeTab, assetTreeExpanded, assetTreeNodes, assetTreeQuery, assetTreeSelected, expandAllAssetTree, exportAssetTreeJSON, exportAssetTreePNG, exportAssetTreeSVG, historyEntries, selectAssetTreeNode, setAssetTreeExpanded, setAssetTreeQuery, setFindingDrawerHistoryId, setFindingDrawerId, toggleAssetTreeNode }: AssetTreeTabProps) {
  return (
    <>
      {activeTab === 'assetTree' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold">Visual Attack Surface</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">Read-only tree built from locally stored scan history. It groups roots, subdomains, open services, web endpoints, technologies, API/config clues, CVE matches, TLS and DNS observations. It does not run new scans.</p>
              </div>
              <span className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-400">{assetTreeNodes.length} root(s) · {historyEntries.length} history record(s)</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <input value={assetTreeQuery} onChange={(event) => setAssetTreeQuery(event.target.value)} placeholder="Filter assets, technologies, CVEs…" className="min-h-10 min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs" />
              <button type="button" onClick={expandAllAssetTree} disabled={!assetTreeNodes.length} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Expand all</button>
              <button type="button" onClick={() => setAssetTreeExpanded(new Set())} disabled={!assetTreeNodes.length} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Collapse all</button>
              <button type="button" onClick={exportAssetTreeJSON} disabled={!assetTreeNodes.length} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Export JSON</button>
              <button type="button" onClick={exportAssetTreeSVG} disabled={!assetTreeNodes.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Export SVG</button>
              <button type="button" onClick={() => void exportAssetTreePNG()} disabled={!assetTreeNodes.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Export PNG</button>
            </div>
          </div>
          {!assetTreeNodes.length ? (
            <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/60 p-8 text-center text-xs text-slate-400">No matching asset data. Run or import an authorized scan, then refresh History.</div>
          ) : (
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_20rem]">
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-3 sm:p-4">
                {assetTreeNodes.map((node) => <AssetTreeBranch key={node.id} node={node} depth={0} expanded={assetTreeExpanded} onToggle={toggleAssetTreeNode} onSelect={selectAssetTreeNode} />)}
              </div>
              <aside className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                <h3 className="text-sm font-bold">Selected node</h3>
                {assetTreeSelected ? (
                  <div className="mt-3 space-y-2 text-xs">
                    <div className="rounded bg-slate-950 p-3"><div className="text-[10px] uppercase text-slate-500">Type</div><div className="mt-1 text-sky-300">{assetTreeSelected.type}</div></div>
                    <div className="rounded bg-slate-950 p-3"><div className="text-[10px] uppercase text-slate-500">Asset</div><div className="mt-1 break-all text-slate-200">{assetTreeSelected.label}</div></div>
                    {assetTreeSelected.status && <div className="rounded bg-slate-950 p-3"><div className="text-[10px] uppercase text-slate-500">Status</div><div className="mt-1 text-amber-300">{assetTreeSelected.status}</div></div>}
                    {assetTreeSelected.meta && <div className="rounded bg-slate-950 p-3"><div className="text-[10px] uppercase text-slate-500">Metadata</div><div className="mt-1 break-all text-slate-400">{assetTreeSelected.meta}</div></div>}
                    {assetTreeSelected.findingId && <button type="button" onClick={() => { setFindingDrawerId(assetTreeSelected.findingId || null); setFindingDrawerHistoryId(assetTreeSelected.historyId ?? null); }} className="w-full rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500">Open remediation guide</button>}
                  </div>
                ) : <p className="mt-3 text-xs leading-relaxed text-slate-500">Click a node to inspect its metadata. Finding and CVE-linked nodes can open the remediation drawer where a guide is available.</p>}
              </aside>
            </div>
          )}
        </div>
      )}
    </>
  );
}
