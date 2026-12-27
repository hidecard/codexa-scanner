import React, { useMemo, useState } from 'react';
import { ExportJSON, ExportPDF, ExportText } from '../../../wailsjs/go/main/App';
import { main } from '../../../wailsjs/go/models';
import {
  areAllVisibleSelected,
  buildBulkHistoryCSV,
  buildBulkHistoryJSON,
  filterAndSortHistoryEntries,
  parseHistoryEntryMeta,
  selectAllVisibleToggleIds,
  type HistoryGradeFilter,
  type HistorySeverityFilter,
  type HistorySortOrder,
} from '../../lib/historyFilter';
import { ActiveTab } from '../../lib/nav';
import { EmptyState, SkeletonRows, Spinner } from '../ui';

export interface HistoryTabProps {
  activeTab: ActiveTab;
  exportEngagementReport: (...args: any[]) => any;
  formatHistoryResult: (...args: any[]) => any;
  handleClearHistory: (...args: any[]) => any;
  handleDeleteHistoryEntry: (...args: any[]) => any;
  historyEntries: main.HistoryEntry[];
  historyError: string;
  historySearch: string;
  historyTarget: string;
  historyTypeFilter: 'all' | 'port' | 'http' | 'subdomain' | 'fuzzer' | 'tls' | 'dns' | 'ip';
  isHistoryBusy: boolean;
  portDiff: main.PortScanDiff | null;
  refreshHistory: (...args: any[]) => any;
  runSnapshotCompare: (...args: any[]) => any;
  runWebAuditDiff: (...args: any[]) => any;
  selectedHistoryEntries: main.HistoryEntry[];
  selectedHistoryIds: number[];
  setHistorySearch: React.Dispatch<React.SetStateAction<string>>;
  setHistoryTarget: React.Dispatch<React.SetStateAction<string>>;
  setHistoryTypeFilter: React.Dispatch<React.SetStateAction<'all' | 'port' | 'http' | 'subdomain' | 'fuzzer' | 'tls' | 'dns' | 'ip'>>;
  snapshotDiff: main.SnapshotDiff | null;
  toggleHistorySelection: (...args: any[]) => any;
  webAuditDiff: main.WebAuditDiff | null;
}

export function HistoryTab({ activeTab, exportEngagementReport, formatHistoryResult, handleClearHistory, handleDeleteHistoryEntry, historyEntries, historyError, historySearch, historyTarget, historyTypeFilter, isHistoryBusy, portDiff, refreshHistory, runSnapshotCompare, runWebAuditDiff, selectedHistoryEntries, selectedHistoryIds, setHistorySearch, setHistoryTarget, setHistoryTypeFilter, snapshotDiff, toggleHistorySelection, webAuditDiff }: HistoryTabProps) {
  const [gradeFilter, setGradeFilter] = useState<HistoryGradeFilter>('all');
  const [severityFilter, setSeverityFilter] = useState<HistorySeverityFilter>('all');
  const [sortOrder, setSortOrder] = useState<HistorySortOrder>('newest');
  // Instant client-side narrowing of the loaded entries; Refresh / Search
  // still re-queries the backend by target text and scan type.
  const visibleEntries = useMemo(
    () => filterAndSortHistoryEntries(historyEntries, { query: historySearch, scanType: historyTypeFilter, grade: gradeFilter, severity: severityFilter }, sortOrder),
    [historyEntries, historySearch, historyTypeFilter, gradeFilter, severityFilter, sortOrder],
  );
  const visibleIds = visibleEntries.map((entry) => entry.id);
  const allVisibleSelected = areAllVisibleSelected(selectedHistoryIds, visibleIds);
  const selectedVisibleCount = visibleIds.filter((id) => selectedHistoryIds.includes(id)).length;
  const toggleSelectAllVisible = () => {
    for (const id of selectAllVisibleToggleIds(selectedHistoryIds, visibleIds)) toggleHistorySelection(id);
  };
  const clearFilters = () => {
    setHistorySearch('');
    setHistoryTypeFilter('all');
    setGradeFilter('all');
    setSeverityFilter('all');
    setSortOrder('newest');
  };
  return (
    <>
      {activeTab === 'history' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <p className="text-xs text-slate-400">Scan results are stored locally in the operating system's user configuration folder (up to 2,000 entries). Targets/results are saved with bounded redaction (credentials, sensitive URL query/fragments, and sensitive keys); review before sharing.</p>
            {historyError && <p role="alert" className="rounded-lg border border-rose-800 bg-rose-950/50 px-3 py-2 text-xs text-rose-300">{historyError}</p>}
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <input value={historySearch} onChange={(e) => setHistorySearch(e.target.value)} placeholder="Search target or type…" aria-label="Search history by target or type" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
              <select value={historyTypeFilter} onChange={(e) => setHistoryTypeFilter(e.target.value as typeof historyTypeFilter)} aria-label="Scan type filter" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                <option value="all">All types</option>
                <option value="port">port</option>
                <option value="http">http</option>
                <option value="subdomain">subdomain</option>
                <option value="fuzzer">fuzzer</option>
                <option value="tls">tls</option>
                <option value="dns">dns</option>
                <option value="ip">ip</option>
              </select>
              <input value={historyTarget} onChange={(e) => setHistoryTarget(e.target.value)} placeholder="Target for port diff" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
              <div className="flex flex-wrap gap-2">
                <button onClick={() => void refreshHistory()} disabled={isHistoryBusy} className="min-h-11 flex-1 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold transition hover:bg-emerald-500 disabled:bg-slate-700">{isHistoryBusy ? <Spinner label="Loading…" /> : 'Refresh / Search'}</button>
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <select value={gradeFilter} onChange={(e) => setGradeFilter(e.target.value as HistoryGradeFilter)} aria-label="Grade filter" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                <option value="all">All grades · Grade အားလုံး</option>
                <option value="A">A</option>
                <option value="B">B</option>
                <option value="C">C</option>
                <option value="D">D</option>
                <option value="F">F</option>
              </select>
              <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value as HistorySeverityFilter)} aria-label="Severity filter" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                <option value="all">All severities · Severity အားလုံး</option>
                <option value="critical">Critical</option>
                <option value="high">High or worse · High အထက်</option>
                <option value="medium">Medium or worse · Medium အထက်</option>
                <option value="low">Low or worse · Low အထက်</option>
                <option value="info">Info or worse · Info အထက်</option>
              </select>
              <select value={sortOrder} onChange={(e) => setSortOrder(e.target.value as HistorySortOrder)} aria-label="Sort history by date" className="min-h-11 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                <option value="newest">Newest first · အသစ်ဆုံး အရင်</option>
                <option value="oldest">Oldest first · အဟောင်းဆုံး အရင်</option>
              </select>
              <button onClick={clearFilters} className="min-h-11 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold">Clear filters · စစ်ထုတ်မှု ရှင်းရန်</button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold">
                <input type="checkbox" checked={allVisibleSelected} disabled={!visibleEntries.length} onChange={toggleSelectAllVisible} ref={(el) => { if (el) el.indeterminate = !allVisibleSelected && selectedVisibleCount > 0; }} className="accent-sky-500" aria-label="Select all visible history entries" />
                Select all visible ({visibleEntries.length}) · မြင်ရသမျှ ရွေးရန်
              </label>
              <button onClick={() => void ExportJSON('scan_history_selected.json', buildBulkHistoryJSON(selectedHistoryEntries))} disabled={!selectedHistoryEntries.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Export Selected JSON ({selectedHistoryEntries.length}) · ရွေးထားသည်များ JSON ထုတ်ရန်</button>
              <button onClick={() => void ExportText('scan_history_selected.csv', buildBulkHistoryCSV(selectedHistoryEntries), 'CSV Files (*.csv)', '*.csv')} disabled={!selectedHistoryEntries.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Export Selected CSV ({selectedHistoryEntries.length}) · ရွေးထားသည်များ CSV ထုတ်ရန်</button>
              <span className="text-[11px] text-slate-500">Showing {visibleEntries.length} of {historyEntries.length} loaded · {selectedHistoryIds.length} selected · ပြသနေသည် {visibleEntries.length}/{historyEntries.length}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <button onClick={() => void runSnapshotCompare()} disabled={isHistoryBusy || selectedHistoryIds.length !== 2} className="min-h-10 rounded-lg border border-emerald-800 bg-emerald-950/40 px-3 py-2 text-xs font-semibold text-emerald-300 disabled:opacity-40">Compare Selected Snapshots ({selectedHistoryIds.length}/2)</button>
              <button onClick={() => void runWebAuditDiff()} disabled={isHistoryBusy || !historyTarget.trim()} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Compare Web Audit Diff</button>
              <button onClick={() => void ExportJSON('scan_history.json', JSON.stringify(historyEntries))} disabled={!historyEntries.length} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Export History JSON</button>
              <button onClick={() => void ExportPDF('scan_history.pdf', JSON.stringify(historyEntries))} disabled={!historyEntries.length} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Export History PDF · မှတ်တမ်း PDF ထုတ်ရန်</button>
              <button onClick={() => exportEngagementReport('json')} disabled={!selectedHistoryEntries.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Engagement JSON ({selectedHistoryEntries.length})</button>
              <button onClick={() => exportEngagementReport('pdf')} disabled={!selectedHistoryEntries.length} className="min-h-10 rounded-lg border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs font-semibold text-sky-300 disabled:opacity-40">Engagement PDF ({selectedHistoryEntries.length})</button>
              <button onClick={() => void handleClearHistory()} disabled={isHistoryBusy} className="min-h-10 rounded-lg border border-rose-800 bg-rose-950/40 px-3 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-950 disabled:opacity-40">Clear All History</button>
            </div>
            <p className="text-[11px] leading-relaxed text-slate-500">Select history records below to build one consolidated engagement report across targets and scan types, or select exactly two records of the same scan type, target, and workspace to compare snapshots. JSON/PDF exports use the shared versioned report envelope and bounded redaction. PDF uses a built-in Latin font, so Myanmar/non-Latin text appears as [non-Latin text] in the PDF — use JSON for the full original text. (PDF တွင် မြန်မာစာလုံးများ မပေါ်နိုင်ပါ၊ အပြည့်အစုံအတွက် JSON ကို သုံးပါ။)</p>
          </div>
          {portDiff && portDiff.target ? <div className="rounded-xl border border-slate-800 bg-slate-900 p-4"><h2 className="mb-2 text-sm font-bold">Port diff · {portDiff.target}</h2><p className="text-xs text-slate-400">Latest: {portDiff.latestAt ? new Date(portDiff.latestAt).toLocaleString() : '—'} · Previous: {portDiff.previousAt ? new Date(portDiff.previousAt).toLocaleString() : '—'}</p><div className="mt-2 flex flex-wrap gap-2">{portDiff.newPorts.map((port) => <span key={`new-${port}`} className="rounded border border-rose-700 bg-rose-950 px-2 py-1 text-xs text-rose-300">NEW PORT DETECTED · {port}</span>)}{portDiff.removedPorts.map((port) => <span key={`removed-${port}`} className="rounded border border-slate-600 px-2 py-1 text-xs text-slate-300">Closed · {port}</span>)}{!portDiff.newPorts.length && !portDiff.removedPorts.length && <span className="text-xs text-slate-500">No changes yet, or fewer than two port scans are saved.</span>}</div></div> : null}
          {webAuditDiff && webAuditDiff.target ? <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-2"><h2 className="text-sm font-bold">Web Audit diff · {webAuditDiff.target}</h2><p className="text-xs text-slate-400">Latest: {webAuditDiff.latestAt ? new Date(webAuditDiff.latestAt).toLocaleString() : '—'} · Previous: {webAuditDiff.previousAt ? new Date(webAuditDiff.previousAt).toLocaleString() : '—'}</p>{webAuditDiff.note && <p className="text-xs text-slate-500">{webAuditDiff.note}</p>}{webAuditDiff.urlDiffs?.map((d) => (<div key={d.url} className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs space-y-1"><div className="font-semibold text-slate-200 break-all">{d.url}</div><div className="flex flex-wrap gap-2">{d.gradeChanged ? <span className="rounded bg-amber-950 border border-amber-800 px-2 py-0.5 text-amber-300">Grade {d.previousGrade || '—'} â†’ {d.latestGrade || '—'}</span> : <span className="text-slate-500">Grade unchanged ({d.latestGrade || '—'})</span>}<span className="rounded bg-slate-800 px-2 py-0.5">Risk {d.previousRiskScore} â†’ {d.latestRiskScore} ({d.riskScoreDelta >= 0 ? '+' : ''}{d.riskScoreDelta})</span>{d.statusChanged && <span className="rounded bg-slate-800 px-2 py-0.5">Status {d.previousStatus} â†’ {d.latestStatus}</span>}{d.certDaysDelta != null && <span className="rounded bg-slate-800 px-2 py-0.5">Cert days {d.previousCertDays ?? 'n/a'} â†’ {d.latestCertDays ?? 'n/a'} ({d.certDaysDelta >= 0 ? '+' : ''}{d.certDaysDelta})</span>}</div><div className="flex flex-wrap gap-2">{d.newMissingHeaders?.map((h) => <span key={`nm-${h}`} className="rounded border border-rose-800 bg-rose-950/40 px-2 py-0.5 text-rose-300">New missing: {h}</span>)}{d.resolvedMissingHeaders?.map((h) => <span key={`rm-${h}`} className="rounded border border-emerald-800 bg-emerald-950/40 px-2 py-0.5 text-emerald-300">Resolved missing: {h}</span>)}{d.newFindingIds?.map((id) => <span key={`nf-${id}`} className="rounded border border-rose-800 bg-rose-950/40 px-2 py-0.5 text-rose-300">New finding: {id}</span>)}{d.resolvedFindingIds?.map((id) => <span key={`rf-${id}`} className="rounded border border-emerald-800 bg-emerald-950/40 px-2 py-0.5 text-emerald-300">Resolved finding: {id}</span>)}</div>{!d.gradeChanged && d.riskScoreDelta === 0 && !d.statusChanged && d.certDaysDelta == null && !(d.newMissingHeaders?.length) && !(d.resolvedMissingHeaders?.length) && !(d.newFindingIds?.length) && !(d.resolvedFindingIds?.length) && <span className="text-slate-500">No compared changes detected.</span>}</div>))}</div> : null}
          {snapshotDiff && (
            <div className="rounded-xl border border-emerald-900 bg-slate-900 p-4 space-y-3" aria-label="Snapshot comparison">
              <h2 className="text-sm font-bold">Snapshot comparison · {snapshotDiff.scanType} · <span className="break-all">{snapshotDiff.target}</span></h2>
              <p className="text-xs text-slate-400">Older: {new Date(snapshotDiff.olderAt).toLocaleString()} · Newer: {new Date(snapshotDiff.newerAt).toLocaleString()}</p>
              {snapshotDiff.note && <p className="text-xs text-slate-400">{snapshotDiff.note}</p>}
              {snapshotDiff.sections?.map((section) => (
                <div key={section.title} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
                  <h3 className="text-xs font-bold text-slate-200">{section.title}</h3>
                  <div className="flex flex-wrap gap-2">
                    {section.added?.map((v) => <span key={`a-${v}`} className="rounded border border-rose-800 bg-rose-950/40 px-2 py-0.5 text-xs text-rose-300">+ {v}</span>)}
                    {section.removed?.map((v) => <span key={`r-${v}`} className="rounded border border-emerald-800 bg-emerald-950/40 px-2 py-0.5 text-xs text-emerald-300">− {v}</span>)}
                  </div>
                  {section.changed?.map((c) => (
                    <p key={c.label} className="text-xs text-slate-300"><span className="font-semibold text-amber-300">{c.label}:</span> <span className="break-all">{c.from || '—'}</span> → <span className="break-all">{c.to || '—'}</span></p>
                  ))}
                </div>
              ))}
            </div>
          )}
          <div className="space-y-2">
            {isHistoryBusy && historyEntries.length === 0 ? <SkeletonRows rows={4} /> : !isHistoryBusy && visibleEntries.length === 0 ? (
              <EmptyState icon="history" title="No history records match the current search/filter." hint="Run a port scan or Web Audit, or clear the search and filters to see stored results." />
            ) : visibleEntries.map((entry) => {
              const meta = parseHistoryEntryMeta(entry);
              return (
              <details key={entry.id} className="rounded-xl border border-slate-800 bg-slate-900 p-3">
                <summary className="cursor-pointer break-all text-xs leading-relaxed">
                  <input type="checkbox" checked={selectedHistoryIds.includes(entry.id)} onChange={() => toggleHistorySelection(entry.id)} onClick={(event) => event.stopPropagation()} className="mr-2 accent-sky-500" aria-label={`Select ${entry.target} for engagement report`} />
                  <span className="mr-2 rounded bg-slate-800 px-2 py-1 text-emerald-300">{entry.scanType}</span>{entry.target}
                  {meta.worstGrade && <span className="ml-2 rounded border border-amber-800 bg-amber-950/40 px-2 py-0.5 text-amber-300">Grade {meta.worstGrade}{meta.maxRiskScore !== null ? ` · Risk ${meta.maxRiskScore}/100` : ''}</span>}
                  {meta.maxSeverity && <span className="ml-2 rounded border border-rose-800 bg-rose-950/40 px-2 py-0.5 capitalize text-rose-300">{meta.maxSeverity} · {meta.findingCount} finding{meta.findingCount === 1 ? '' : 's'}</span>}
                  <span className="ml-3 text-slate-500">{new Date(entry.createdAt).toLocaleString()}</span>
                </summary>
                <div className="mt-3 flex flex-wrap gap-2">
                  <button onClick={() => void ExportJSON(`scan_${entry.scanType}_${entry.id}.json`, entry.result)} className="rounded border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-300 hover:bg-slate-800">Export</button>
                  <button onClick={() => void handleDeleteHistoryEntry(entry.id)} disabled={isHistoryBusy} className="rounded border border-rose-800 bg-rose-950/30 px-2.5 py-1.5 text-[11px] text-rose-300 hover:bg-rose-950 disabled:opacity-40">Delete</button>
                </div>
                <pre className="mt-3 whitespace-pre-wrap break-all rounded bg-slate-950 p-3 text-[10px] text-slate-300">{formatHistoryResult(entry.result)}</pre>
              </details>
              );
            })}
          </div>
        </div>
      )}
    </>
  );
}
