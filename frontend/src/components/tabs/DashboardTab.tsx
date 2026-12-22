import React from 'react';
import { StartPortScan, AnalyzeBulkURLs, ExportJSON, ExportPDF, DiffLatestPortScans, DiffLatestWebAuditScans } from '../../../wailsjs/go/main/App';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';
import { EmptyState, Spinner } from '../ui';

export interface DashboardTabProps {
  findings: main.PortFinding[];
  activeTab: ActiveTab;
  errorMessage: (...args: any[]) => any;
  historyEntries: main.HistoryEntry[];
  historyTarget: string;
  httpResults: main.BulkHeaderResult[];
  isHistoryBusy: boolean;
  portDiff: main.PortScanDiff | null;
  setHistoryError: React.Dispatch<React.SetStateAction<string>>;
  setHistoryTarget: React.Dispatch<React.SetStateAction<string>>;
  setIsHistoryBusy: React.Dispatch<React.SetStateAction<boolean>>;
  setPortDiff: React.Dispatch<React.SetStateAction<main.PortScanDiff | null>>;
  setWebAuditDiff: React.Dispatch<React.SetStateAction<main.WebAuditDiff | null>>;
  target: string;
}

export function DashboardTab({ findings, activeTab, errorMessage, historyEntries, historyTarget, httpResults, isHistoryBusy, portDiff, setHistoryError, setHistoryTarget, setIsHistoryBusy, setPortDiff, setWebAuditDiff, target }: DashboardTabProps) {
  return (
    <>
      {activeTab === 'dashboard' && (
        (() => {
          const recent = historyEntries.slice(0, 8);
          const latestPort = historyEntries.find((e) => e.scanType === 'port');
          const latestHTTP = historyEntries.find((e) => e.scanType === 'http');
          let latestPortCount = 0;
          let latestPortParseError = false;
          if (latestPort) {
            try {
              const parsed = JSON.parse(latestPort.result);
              latestPortCount = Array.isArray(parsed) ? parsed.length : 0;
            } catch {
              latestPortParseError = true;
            }
          }
          const httpSeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
          let latestHTTPTargets = 0;
          let latestHTTPAvgRisk = 0;
          let latestHTTPParseError = false;
          if (latestHTTP) {
            try {
              const parsed = JSON.parse(latestHTTP.result);
              const results = Array.isArray(parsed) ? parsed : [];
              latestHTTPTargets = results.length;
              let riskTotal = 0;
              let riskCount = 0;
              for (const r of results) {
                if (typeof r?.riskScore === 'number') { riskTotal += r.riskScore; riskCount += 1; }
                const findings = Array.isArray(r?.findings) ? r.findings : [];
                for (const f of findings) {
                  const sev = String(f?.severity || '').toLowerCase();
                  if (sev in httpSeverity) httpSeverity[sev] += 1;
                  else if (sev) httpSeverity.info += 1;
                }
              }
              latestHTTPAvgRisk = riskCount ? Math.round(riskTotal / riskCount) : 0;
            } catch {
              latestHTTPParseError = true;
            }
          }
          const totalFindings = Object.values(httpSeverity).reduce((a, b) => a + b, 0);
          const scannedStackText = httpResults.flatMap((r) => (r.technologies || []).concat(r.edgeServices || [])).join(' ').toLowerCase();
          const matchedFeedTargets = (item: main.ThreatFeedItem) => {
            const product = (item.product || '').toLowerCase().replace(/[-_]/g, ' ');
            if (!product || !scannedStackText) return 0;
            return httpResults.filter((r) => (r.technologies || []).concat(r.edgeServices || []).join(' ').toLowerCase().includes(product)).length;
          };
          const hasData = historyEntries.length > 0 || httpResults.length > 0 || findings.length > 0;
          const exportHistoryJSON = () => void ExportJSON('scan_history.json', JSON.stringify(historyEntries));
          const exportHistoryPDF = () => void ExportPDF('scan_history.pdf', JSON.stringify(historyEntries));

          // Re-scan & Compare: re-run latest port scan and web audit for a target, then diff
          const handleRescanAndCompare = async () => {
            if (!historyTarget.trim()) {
              setHistoryError('Enter a target to re-scan and compare');
              return;
            }
            setIsHistoryBusy(true);
            setHistoryError('');
            try {
              // Get latest port scan target
              const latestPort = historyEntries.find((e) => e.scanType === 'port' && e.target === historyTarget.trim());
              const latestHTTP = historyEntries.find((e) => e.scanType === 'http' && e.target === historyTarget.trim());

              if (latestPort) {
                try {
                  const parsed = JSON.parse(latestPort.result);
                  const ports = Array.isArray(parsed) ? parsed.map((p: any) => p.port).filter((p: number) => p > 0) : [];
                  if (ports.length) {
                    await StartPortScan(historyTarget.trim(), Math.min(...ports), Math.max(...ports), 200, 800, true);
                  }
                } catch {}
              }

              if (latestHTTP) {
                try {
                  const parsed = JSON.parse(latestHTTP.result);
                  const urls = Array.isArray(parsed) ? parsed.map((r: any) => r.url).filter((u: string) => u) : [];
                  if (urls.length) {
                    await AnalyzeBulkURLs(urls.join('\n'), 10, true, 0, 0, 0, '', 10, {}, '', '', '', main.CustomRulesFile.createFrom({ secretPatterns: [], headerRules: [], pathWordlists: [] }));
                  }
                } catch {}
              }

              // Wait a bit for scans to complete, then refresh diffs
              setTimeout(async () => {
                try {
                  const [portDiffResult, webAuditDiffResult] = await Promise.all([
                    DiffLatestPortScans(historyTarget.trim()),
                    DiffLatestWebAuditScans(historyTarget.trim()),
                  ]);
                  setPortDiff(portDiffResult);
                  setWebAuditDiff(webAuditDiffResult);
                } catch {}
                setIsHistoryBusy(false);
              }, 5000);
            } catch (error) {
              setHistoryError(errorMessage(error, 'Re-scan failed'));
              setIsHistoryBusy(false);
            }
          };

          const Stat = ({ label, value, note }: { label: string; value: string | number; note?: string }) => (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
              <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">{label}</div>
              <div className="mt-1 text-2xl font-bold text-slate-100">{value}</div>
              {note ? <div className="mt-1 text-xs text-slate-400">{note}</div> : null}
            </div>
          );
return (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <Stat label="History records" value={historyEntries.length} note={historyEntries.length ? 'Latest 50 loaded from local SQLite' : 'No local records loaded'} />
                <Stat label="Latest port scan" value={latestPort ? latestPortCount : '—'} note={latestPort ? `${latestPort.target}${latestPortParseError ? ' (result unreadable)' : ' open ports in snapshot'}` : 'No port scan saved yet'} />
                <Stat label="Latest Web Audit" value={latestHTTP ? `${latestHTTPTargets} target(s)` : '—'} note={latestHTTP ? (latestHTTPParseError ? 'Result unreadable' : `Avg risk ${latestHTTPAvgRisk}/100`) : 'No Web Audit saved yet'} />
                <Stat label="Finding severity (latest Web Audit)" value={totalFindings} note={latestHTTP ? 'Counts from stored findings' : 'No findings summary available'} />
              </div>

              <div className="grid gap-4 xl:grid-cols-2">
                    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
                      <h3 className="text-sm font-bold">Open ports / findings breakdown</h3>
                      <div className="grid gap-2 sm:grid-cols-2">
                        <div className="rounded-lg bg-slate-950 p-3">
                          <div className="text-[11px] text-slate-500">Open ports (latest saved port scan)</div>
                          <div className="mt-1 text-xl font-bold text-emerald-300">{latestPort ? (latestPortParseError ? 'n/a' : latestPortCount) : '—'}</div>
                          <div className="text-xs text-slate-400 break-all">{latestPort ? latestPort.target : 'Run a port scan to populate'}</div>
                        </div>
                        <div className="rounded-lg bg-slate-950 p-3">
                          <div className="text-[11px] text-slate-500">Current session (unsaved) context</div>
                          <div className="mt-1 text-xs text-slate-300">Ports found now: <strong>{findings.length}</strong></div>
                          <div className="text-xs text-slate-300">Web Audit results now: <strong>{httpResults.length}</strong></div>
                        </div>
                      </div>
                      <div className="space-y-2">
                        {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => {
                          const count = httpSeverity[sev];
                          const pct = totalFindings ? Math.round((count / totalFindings) * 100) : 0;
                          return (
                            <div key={sev}>
                              <div className="mb-1 flex items-center justify-between text-xs"><span className="uppercase text-slate-400">{sev}</span><span className="text-slate-300">{count}</span></div>
                              <div className="h-2 overflow-hidden rounded bg-slate-800"><div className={`h-full ${sev === 'critical' || sev === 'high' ? 'bg-rose-500' : sev === 'medium' ? 'bg-amber-500' : sev === 'low' ? 'bg-sky-500' : 'bg-slate-500'}`} style={{ width: `${pct}%` }} /></div>
                            </div>
                          );
                        })}
                        {!latestHTTP && <p className="text-xs text-slate-500">No saved Web Audit findings to chart yet.</p>}
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
                      <h3 className="text-sm font-bold">Recent scans &amp; report links</h3>
                      <div className="flex flex-wrap gap-2">
                        <input aria-label="Re-scan target" value={historyTarget} onChange={(e) => setHistoryTarget(e.target.value)} placeholder="Target to re-scan" className="min-h-10 min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs" />
                        <button type="button" onClick={() => void handleRescanAndCompare()} disabled={isHistoryBusy || !historyTarget.trim()} className="min-h-10 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40">{isHistoryBusy ? <Spinner label="Re-scanning…" /> : 'Re-scan & Compare'}</button>
                      </div>
                      {recent.length ? recent.map((entry) => (
                        <div key={entry.id} className="flex flex-col gap-2 rounded-lg bg-slate-950 p-3 sm:flex-row sm:items-center sm:justify-between">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs"><span className="rounded bg-slate-800 px-2 py-0.5 text-emerald-300">{entry.scanType}</span><span className="break-all text-slate-200">{entry.target}</span></div>
                            <div className="mt-1 text-[11px] text-slate-500">{new Date(entry.createdAt).toLocaleString()}</div>
                          </div>
                          <button onClick={() => void ExportJSON(`scan_${entry.scanType}_${entry.id}.json`, entry.result)} className="shrink-0 rounded border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-300 hover:bg-slate-800">Export</button>
                        </div>
                      )) : <EmptyState icon="activity" title="No recent scan records." hint="Run a port scan or Web Audit — results are saved to local history automatically." />}
                      {portDiff && (portDiff.newPorts.length || portDiff.removedPorts.length) ? (
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                          <div className="font-semibold text-slate-300">Latest port diff · {portDiff.target}</div>
                          <div className="mt-2 flex flex-wrap gap-2">{portDiff.newPorts.map((p) => <span key={`dn-${p}`} className="rounded border border-rose-800 bg-rose-950/50 px-2 py-0.5 text-rose-300">New {p}</span>)}{portDiff.removedPorts.map((p) => <span key={`dr-${p}`} className="rounded border border-slate-700 px-2 py-0.5 text-slate-300">Closed {p}</span>)}</div>
                        </div>
                      ) : portDiff?.target ? <p className="text-xs text-slate-500">No port changes for {portDiff.target} (or fewer than two snapshots).</p> : null}
                    </div>
                  </div>
                </div>
          );
        })()
      )}

    </>
  );
}
