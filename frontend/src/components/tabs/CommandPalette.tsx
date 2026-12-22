import React from 'react';
import { NAV_GROUPS, GROUP_ORDER } from '../../lib/nav';
import { ActiveTab } from '../../lib/nav';
import { Icon } from '../ui';

export interface CommandPaletteProps {
  commandPaletteOpen: boolean;
  isPaused: boolean;
  loadCVEFeed: (...args: any[]) => any;
  loadWorkspaces: (...args: any[]) => any;
  paletteQuery: string;
  refreshHistory: (...args: any[]) => any;
  setActiveTab: React.Dispatch<React.SetStateAction<ActiveTab>>;
  setCommandPaletteOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setPaletteQuery: React.Dispatch<React.SetStateAction<string>>;
  syncCVEFeed: (...args: any[]) => any;
  togglePause: (...args: any[]) => any;
}

export function CommandPalette({ commandPaletteOpen, isPaused, loadCVEFeed, loadWorkspaces, paletteQuery, refreshHistory, setActiveTab, setCommandPaletteOpen, setPaletteQuery, syncCVEFeed, togglePause }: CommandPaletteProps) {
  return (
    <>
      {commandPaletteOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-4 pt-[10vh] backdrop-blur-sm" onClick={()=>setCommandPaletteOpen(false)}>
          <div role="dialog" aria-label="Command palette" className="cx-fade-in w-full max-w-xl rounded-2xl border border-slate-700 bg-slate-900 p-3 shadow-2xl" onClick={(e)=>e.stopPropagation()}>
            <div className="flex items-center gap-2.5 px-1"><Icon name="inspector" size={17} className="text-emerald-300" /><input autoFocus value={paletteQuery} onChange={(e)=>setPaletteQuery(e.target.value)} placeholder="Go to module or action... (Ctrl/Cmd+K)" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm outline-none focus:border-emerald-500" /><span className="cx-kbd shrink-0">Esc</span></div>
            <div className="mt-2 max-h-72 space-y-1 overflow-auto">
              {GROUP_ORDER.map((group) => {
                const groupData = NAV_GROUPS[group];
                const isSingleTab = groupData.tabs.length === 1;
                if (isSingleTab) {
                  const tab = groupData.tabs[0];
                  return (
                    <button key={group} type="button" onClick={()=>{ setActiveTab(tab.id); if(tab.id==='history' || tab.id==='assetTree') void refreshHistory(); if(tab.id==='workspaces') void loadWorkspaces(); setCommandPaletteOpen(false); }} className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800"><Icon name={tab.id} size={15} className="text-slate-500" />{tab.label} <span className="ml-auto text-xs text-slate-500">module</span></button>
                  );
                }
                return (
                  <div key={group}>
                    <span className="px-3 py-1 text-[11px] text-slate-500">{groupData.label}</span>
                    {groupData.tabs.map((tab) => (
                      <button key={tab.id} type="button" onClick={()=>{ setActiveTab(tab.id); if(tab.id==='history' || tab.id==='assetTree') void refreshHistory(); if(tab.id==='workspaces') void loadWorkspaces(); setCommandPaletteOpen(false); }} className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800"><Icon name={tab.id} size={15} className="text-slate-500" />{tab.label} <span className="ml-auto text-xs text-slate-500">module</span></button>
                    ))}
                  </div>
                );
              })}
              <hr className="border-slate-800 my-1" />
              <span className="px-3 py-1 text-[11px] text-slate-500">Actions</span>
              <button type="button" onClick={()=>{ void refreshHistory(); setActiveTab('history'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Refresh History <span className="text-xs text-slate-500">action</span></button>
              <button type="button" onClick={()=>{ void togglePause(); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">{isPaused?'Resume scans':'Pause scans'} <span className="text-xs text-slate-500">action</span></button>
              <hr className="border-slate-800 my-1" />
              <span className="px-3 py-1 text-[11px] text-slate-500">CVE Feed</span>
              <button type="button" onClick={()=>{ setActiveTab('cvefeed'); void loadCVEFeed(); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Open CVE Feed <span className="text-xs text-slate-500">module</span></button>
              <button type="button" onClick={()=>{ void syncCVEFeed(); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Sync Live CVE Feed <span className="text-xs text-slate-500">action</span></button>
              <hr className="border-slate-800 my-1" />
              <span className="px-3 py-1 text-[11px] text-slate-500">Workspaces</span>
              <button type="button" onClick={()=>{ setActiveTab('workspaces'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Open Workspaces tab <span className="text-xs text-slate-500">action</span></button>
              <button type="button" onClick={()=>{ setActiveTab('workspaces'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Create Workspace <span className="text-xs text-slate-500">action</span></button>
              <button type="button" onClick={()=>{ setActiveTab('workspaces'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Assign History to Workspace <span className="text-xs text-slate-500">action</span></button>
              <hr className="border-slate-800 my-1" />
              <span className="px-3 py-1 text-[11px] text-slate-500">Import & Inspector</span>
              <button type="button" onClick={()=>{ setActiveTab('import'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">Import Nmap XML / Subdomains <span className="text-xs text-slate-500">action</span></button>
              <button type="button" onClick={()=>{ setActiveTab('inspector'); setCommandPaletteOpen(false); }} className="w-full rounded px-3 py-2 text-left text-sm hover:bg-slate-800">HTTP Inspector & Replay <span className="text-xs text-slate-500">action</span></button>
            </div>
            <div className="mt-2 flex items-center gap-2 px-1 text-[11px] text-slate-500"><span className="cx-kbd">Esc</span> to close · <span className="cx-kbd">Ctrl K</span> to open</div>
          </div>
        </div>
      )}

    </>
  );
}
