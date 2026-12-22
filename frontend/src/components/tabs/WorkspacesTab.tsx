import React from 'react';
import { GetWorkspaceScans } from '../../../wailsjs/go/main/App';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';
import { EmptyState } from '../ui';

export interface WorkspacesTabProps {
  activeTab: ActiveTab;
  formatHistoryResult: (...args: any[]) => any;
  handleAssignHistoryToWorkspace: (...args: any[]) => any;
  handleCreateWorkspace: (...args: any[]) => any;
  handleDeleteWorkspace: (...args: any[]) => any;
  historyEntries: main.HistoryEntry[];
  newWorkspaceDesc: string;
  newWorkspaceName: string;
  selectedHistoryIds: number[];
  selectedWorkspaceID: number | null;
  setHistoryEntries: React.Dispatch<React.SetStateAction<main.HistoryEntry[]>>;
  setNewWorkspaceDesc: React.Dispatch<React.SetStateAction<string>>;
  setNewWorkspaceName: React.Dispatch<React.SetStateAction<string>>;
  setSelectedWorkspaceID: React.Dispatch<React.SetStateAction<number | null>>;
  toggleHistorySelection: (...args: any[]) => any;
  workspaceError: string;
  workspaces: main.Workspace[];
}

export function WorkspacesTab({ activeTab, formatHistoryResult, handleAssignHistoryToWorkspace, handleCreateWorkspace, handleDeleteWorkspace, historyEntries, newWorkspaceDesc, newWorkspaceName, selectedHistoryIds, selectedWorkspaceID, setHistoryEntries, setNewWorkspaceDesc, setNewWorkspaceName, setSelectedWorkspaceID, toggleHistorySelection, workspaceError, workspaces }: WorkspacesTabProps) {
  return (
    <>
      {activeTab === 'workspaces' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h2 className="text-sm font-bold">Engagement Workspaces</h2>
            <p className="text-xs text-slate-400">Organize scan history by client/engagement. Assign history entries to workspaces for isolated multi-client management.</p>
            
            <div className="flex flex-wrap gap-3">
              <input
                value={newWorkspaceName}
                onChange={(e) => setNewWorkspaceName(e.target.value)}
                placeholder="Workspace name (e.g., Client Corp - Q4 2026)"
                className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500"
              />
              <input
                value={newWorkspaceDesc}
                onChange={(e) => setNewWorkspaceDesc(e.target.value)}
                placeholder="Description (optional)"
                className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500"
              />
              <button onClick={handleCreateWorkspace} disabled={!newWorkspaceName.trim()} className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-40">Create Workspace</button>
            </div>
            
            {workspaceError && <p className="text-rose-400 text-xs">{workspaceError}</p>}
            
            {workspaces.length === 0 ? (
              <EmptyState icon="workspaces" title="No workspaces yet. Create one above." hint="Workspaces group scans, schedules and reports per client or project." />
            ) : (
              <div className="space-y-2">
                {workspaces.map((ws) => (
                  <div key={ws.id} className={`flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between rounded-lg border p-3 ${selectedWorkspaceID === ws.id ? 'border-emerald-600 bg-emerald-950/20' : 'border-slate-800 bg-slate-900'}`}>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm">
                        <span className="font-semibold text-slate-100">{ws.name}</span>
                        {selectedWorkspaceID === ws.id && <span className="rounded bg-emerald-600 px-2 py-0.5 text-[10px] text-white">Active</span>}
                      </div>
                      {ws.description && <div className="mt-1 text-xs text-slate-400 truncate">{ws.description}</div>}
                      <div className="mt-1 text-[11px] text-slate-500">Created: {new Date(ws.createdAt).toLocaleString()}</div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        onClick={() => setSelectedWorkspaceID(selectedWorkspaceID === ws.id ? null : ws.id)}
                        className={`rounded border px-3 py-1.5 text-xs font-semibold ${selectedWorkspaceID === ws.id ? 'bg-emerald-600 border-emerald-600 text-white' : 'border-slate-700 text-slate-300 hover:bg-slate-800'}`}
                      >
                        {selectedWorkspaceID === ws.id ? 'Deselect' : 'Select'}
                      </button>
                      <button
                        onClick={() => handleDeleteWorkspace(ws.id)}
                        className="rounded border border-rose-800 bg-rose-950/30 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-950"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {selectedWorkspaceID && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
              <h3 className="text-sm font-bold">Assign History Entries to Selected Workspace</h3>
              <p className="text-xs text-slate-400">Select history entries below and assign them to the active workspace.</p>
              <div className="space-y-2 max-h-96 overflow-auto">
                {historyEntries.map((entry) => (
                  <div key={entry.id} className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 p-2 sm:flex-row sm:justify-between">
                    <div className="flex items-center gap-2 min-w-0">
                      <input
                        type="checkbox"
                        checked={selectedHistoryIds.includes(entry.id)}
                        onChange={() => toggleHistorySelection(entry.id)}
                        className="accent-emerald-500"
                      />
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-emerald-300">{entry.scanType}</span>
                      <span className="truncate text-sm text-slate-200">{entry.target}</span>
                    </div>
                    <button
                      onClick={() => handleAssignHistoryToWorkspace(entry.id)}
                      disabled={selectedWorkspaceID === null}
                      className="shrink-0 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700 disabled:opacity-40"
                    >
                      Assign
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {selectedWorkspaceID && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
              <h3 className="text-sm font-bold">Workspace Scan History</h3>
              <button onClick={async () => { const scans = await GetWorkspaceScans(selectedWorkspaceID!, 50); setHistoryEntries(scans); }} className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700">Load Workspace Scans</button>
              <div className="space-y-2 max-h-96 overflow-auto">
                {historyEntries.map((entry) => (
                  <details key={entry.id} className="rounded-lg border border-slate-800 bg-slate-900">
                    <summary className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between p-3 cursor-pointer">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-emerald-300">{entry.scanType}</span>
                        <span className="truncate text-sm text-slate-200">{entry.target}</span>
                      </div>
                      <div className="text-[11px] text-slate-500">{new Date(entry.createdAt).toLocaleString()}</div>
                    </summary>
                    <pre className="m-3 whitespace-pre-wrap break-all rounded bg-slate-950 p-3 text-[10px] text-slate-300">{formatHistoryResult(entry.result)}</pre>
                  </details>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

    </>
  );
}
