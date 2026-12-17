import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { BrowserOpenURL } from '../../../wailsjs/runtime/runtime';
import { ActiveTab } from '../../lib/nav';

export interface CveFeedTabProps {
  activeTab: ActiveTab;
  cveFeedError: string;
  cveFeedFilter: 'ALL' | 'KEV' | 'CRITICAL' | 'AFFECTED';
  cveFeedLastSynced: string;
  cveFeedSearch: string;
  cveFeedStatus: string;
  cveFeedSummary: main.CVEFeedSummary | null;
  isCVEFeedLoading: boolean;
  loadCVEFeed: (...args: any[]) => any;
  setCVEFeedFilter: React.Dispatch<React.SetStateAction<'ALL' | 'KEV' | 'CRITICAL' | 'AFFECTED'>>;
  setCVEFeedSearch: React.Dispatch<React.SetStateAction<string>>;
  syncCVEFeed: (...args: any[]) => any;
}

export function CveFeedTab({ activeTab, cveFeedError, cveFeedFilter, cveFeedLastSynced, cveFeedSearch, cveFeedStatus, cveFeedSummary, isCVEFeedLoading, loadCVEFeed, setCVEFeedFilter, setCVEFeedSearch, syncCVEFeed }: CveFeedTabProps) {
  return (
    <>
      {activeTab === 'cvefeed' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="text-sm font-bold text-slate-100">Live CVE Feed & Asset Correlation</h2>
                <p className="text-xs text-slate-400">CISA KEV + NVD Critical/High CVEs cached locally. Matched against your scanned assets.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button onClick={() => void syncCVEFeed()} disabled={isCVEFeedLoading} className="min-h-10 rounded-lg bg-cyan-700 px-3 py-2 text-xs font-semibold hover:bg-cyan-600 disabled:opacity-50">{isCVEFeedLoading ? 'Syncing…' : 'Sync Now'}</button>
                <button onClick={() => void loadCVEFeed()} disabled={isCVEFeedLoading} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold disabled:opacity-40">Refresh</button>
              </div>
            </div>
            {cveFeedLastSynced && <p className="text-xs text-cyan-300">Last synced: {cveFeedLastSynced}</p>}
            {cveFeedStatus && <p className="text-xs text-emerald-300">{cveFeedStatus}</p>}
            {cveFeedError && <p className="rounded border border-amber-800 bg-amber-950/30 px-2 py-2 text-xs text-amber-300">{cveFeedError}</p>}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap gap-2">
                {(['ALL', 'KEV', 'CRITICAL', 'AFFECTED'] as const).map((f) => (
                  <button key={f} type="button" onClick={() => { setCVEFeedFilter(f); void loadCVEFeed(); }} className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${cveFeedFilter === f ? 'bg-emerald-600 text-white shadow-xs shadow-emerald-950/60' : 'bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800'}`}>
                    {f === 'ALL' ? 'All Recent' : f === 'KEV' ? '⚠️ CISA Exploited' : f === 'CRITICAL' ? '🔴 Critical Only' : '🎯 Affects My Targets'}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                <input type="text" value={cveFeedSearch} onChange={(e) => setCVEFeedSearch(e.target.value)} placeholder="Search CVE ID or product (nginx, wordpress...)" className="min-w-[250px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 outline-none focus:border-emerald-500" />
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            {cveFeedSummary?.items && cveFeedSummary.items.length > 0 ? (
              <>
                <div className="mb-3 flex flex-wrap gap-2 text-xs">
                  <span className="rounded bg-emerald-950/50 px-2 py-1 text-emerald-300">Total: {cveFeedSummary.totalCached}</span>
                  <span className="rounded bg-rose-950/50 px-2 py-1 text-rose-300">CISA KEV: {cveFeedSummary.kevCount}</span>
                  <span className="rounded bg-amber-950/50 px-2 py-1 text-amber-300">Affects Your Assets: {cveFeedSummary.affectedCount}</span>
                </div>
                <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                  {cveFeedSummary.items
                    .filter((item) => {
                      if (!cveFeedSearch) return true;
                      const search = cveFeedSearch.toLowerCase();
                      return item.cveId.toLowerCase().includes(search) || item.product.toLowerCase().includes(search) || item.vendor.toLowerCase().includes(search) || item.title.toLowerCase().includes(search);
                    })
                    .slice(0, 50)
                    .map((item) => (
                      <div key={item.cveId} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                          <span className="font-mono text-cyan-300">{item.cveId}</span>
                          {item.isKev && <span className="rounded bg-rose-950 px-1.5 py-0.5 font-semibold text-rose-300">KEV Active</span>}
                          {item.matchedTargets?.length > 0 && <span className="rounded bg-amber-950 px-1.5 py-0.5 font-semibold text-amber-300">Affects {item.matchedTargets.length} Target{item.matchedTargets.length === 1 ? '' : 's'}</span>}
                          <span className={`rounded bg-slate-800 px-1.5 py-0.5 text-slate-300 ${item.severity === 'CRITICAL' ? 'text-rose-300' : item.severity === 'HIGH' ? 'text-amber-300' : ''}`}>
                            {item.severity}{item.cvssScore ? ` · CVSS ${item.cvssScore}` : ''}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-slate-200">{item.vendor ? `${item.vendor} / ` : ''}{item.product}</div>
                        <div className="text-xs text-slate-400 line-clamp-1">{item.title}</div>
                        <div className="text-[11px] text-slate-500 line-clamp-2">{item.description}</div>
                        {item.matchedTargets?.length > 0 && (
                          <div className="text-[10px] text-emerald-300 font-mono">
                            Affected: {item.matchedTargets?.slice(0, 3).join(', ')}{item.matchedTargets && item.matchedTargets.length > 3 ? ` +${item.matchedTargets.length - 3} more` : ''}
                          </div>
                        )}
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {item.references?.slice(0, 2).map((ref, idx) => (
                            <button key={idx} type="button" onClick={() => void BrowserOpenURL(ref)} className="text-[10px] text-sky-400 hover:underline" title="Open reference">{new URL(ref).hostname}</button>
                          ))}
                          {item.references && item.references.length > 2 && <span className="text-[10px] text-slate-500">+{item.references.length - 2} more</span>}
                        </div>
                      </div>
                    ))}
                </div>
                {cveFeedSummary.items.length > 50 && <p className="mt-3 text-xs text-slate-500 text-center">Showing 50 of {cveFeedSummary.items.length} entries. Use search to filter.</p>}
              </>
            ) : (
              <p className="text-center text-xs text-slate-500 py-8">No CVE feed data. Click "Sync Now" to fetch from CISA KEV and NVD, or "Refresh" to load local cache.</p>
            )}
          </div>
        </div>
      )}
    </>
  );
}
