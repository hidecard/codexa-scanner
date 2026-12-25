import React from 'react';
import { Spinner } from '../ui';
import { ExportJSON, ExportPortsCSV } from '../../../wailsjs/go/main/App';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';
import { CIDRSweepResult } from '../../lib/cidr';
import { PORT_SCAN_PRESETS, ScanProfileId, matchPortScanPreset } from '../../lib/presets';
import { ScanProfileSelector } from '../ScanProfileSelector';

export interface ScannerTabProps {
  activeTab: ActiveTab;
  cidrEndPort: number;
  cidrError: string;
  cidrJitterMs: number;
  cidrProgress: number;
  cidrResults: CIDRSweepResult | null;
  cidrRps: number;
  cidrScopeConfirmed: boolean;
  cidrStartPort: number;
  cidrTarget: string;
  cidrTimeoutMs: number;
  cidrWorkers: number;
  endPort: number;
  findings: main.PortFinding[];
  handleStartCIDRSweep: (...args: any[]) => any;
  handleStartScan: (...args: any[]) => any;
  handleStopCIDRSweep: (...args: any[]) => any;
  handleStopScan: (...args: any[]) => any;
  isCIDRScanning: boolean;
  isScanning: boolean;
  progress: number;
  resolvedScanTarget: string;
  scanError: string;
  scopeConfirmed: boolean;
  setCidrEndPort: React.Dispatch<React.SetStateAction<number>>;
  setCidrJitterMs: React.Dispatch<React.SetStateAction<number>>;
  setCidrRps: React.Dispatch<React.SetStateAction<number>>;
  setCidrScopeConfirmed: React.Dispatch<React.SetStateAction<boolean>>;
  setCidrStartPort: React.Dispatch<React.SetStateAction<number>>;
  setCidrTarget: React.Dispatch<React.SetStateAction<string>>;
  setCidrTimeoutMs: React.Dispatch<React.SetStateAction<number>>;
  setCidrWorkers: React.Dispatch<React.SetStateAction<number>>;
  setEndPort: React.Dispatch<React.SetStateAction<number>>;
  setScopeConfirmed: React.Dispatch<React.SetStateAction<boolean>>;
  setStartPort: React.Dispatch<React.SetStateAction<number>>;
  setTarget: React.Dispatch<React.SetStateAction<string>>;
  setTimeoutMs: React.Dispatch<React.SetStateAction<number>>;
  setWorkers: React.Dispatch<React.SetStateAction<number>>;
  startPort: number;
  target: string;
  timeoutMs: number;
  workers: number;
}

export function ScannerTab({ activeTab, cidrEndPort, cidrError, cidrJitterMs, cidrProgress, cidrResults, cidrRps, cidrScopeConfirmed, cidrStartPort, cidrTarget, cidrTimeoutMs, cidrWorkers, endPort, findings, handleStartCIDRSweep, handleStartScan, handleStopCIDRSweep, handleStopScan, isCIDRScanning, isScanning, progress, resolvedScanTarget, scanError, scopeConfirmed, setCidrEndPort, setCidrJitterMs, setCidrRps, setCidrScopeConfirmed, setCidrStartPort, setCidrTarget, setCidrTimeoutMs, setCidrWorkers, setEndPort, setScopeConfirmed, setStartPort, setTarget, setTimeoutMs, setWorkers, startPort, target, timeoutMs, workers }: ScannerTabProps) {
  // Profile is derived from the current field values: applying a preset
  // fills the fields, and editing any of them switches back to Custom.
  const scanProfile = matchPortScanPreset({ startPort, endPort, workers, timeoutMs });
  const applyScanProfile = (id: ScanProfileId) => {
    const preset = PORT_SCAN_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setStartPort(preset.startPort);
    setEndPort(preset.endPort);
    setWorkers(preset.workers);
    setTimeoutMs(preset.timeoutMs);
    // The port range changed, so scope must be re-confirmed for the new range.
    setScopeConfirmed(false);
  };
  const activePreset = PORT_SCAN_PRESETS.find((p) => p.id === scanProfile);
  const profileSummary = activePreset
    ? `${activePreset.summaryEn} ${activePreset.summaryMy} Values stay editable below; editing switches to Custom · စိတ်ကြိုက်။`
    : `Custom · စိတ်ကြိုက်: ports ${startPort}–${endPort}, ${workers} workers, ${timeoutMs} ms timeout. Pick Quick / Full / Stealth to fill preset values.`;
  return (
    <>
      {activeTab === 'scanner' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-slate-900 p-3 sm:grid-cols-3 sm:p-4 xl:grid-cols-6">
            <div className="col-span-full sm:col-span-3 xl:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Target IP / Hostname</label>
              <input
                value={target}
                onChange={(e) => { setTarget(e.target.value); setScopeConfirmed(false); }}
                disabled={isScanning}
                className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Start Port</label>
              <input
                type="number"
                value={startPort}
                onChange={(e) => { setStartPort(Number(e.target.value)); setScopeConfirmed(false); }}
                disabled={isScanning}
                className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">End Port</label>
              <input
                type="number"
                value={endPort}
                onChange={(e) => { setEndPort(Number(e.target.value)); setScopeConfirmed(false); }}
                disabled={isScanning}
                className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>

            <div className="col-span-full">
              <ScanProfileSelector
                heading="Scan profile · စကင်ပုံစံ"
                presets={PORT_SCAN_PRESETS}
                selection={scanProfile}
                onSelect={applyScanProfile}
                disabled={isScanning}
                summary={profileSummary}
              />
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="text-[11px] text-slate-500">Range shortcuts:</span>
                {([
                  ['Top 100', 1, 100],
                  ['Top 1000', 1, 1000],
                  ['Web Ports', 80, 8443],
                  ['Full (1-1024)', 1, 1024],
                ] as [string, number, number][]).map(([label, s, e]) => (
                  <button key={label} type="button" disabled={isScanning} onClick={() => { setStartPort(s); setEndPort(e); setScopeConfirmed(false); }} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40">{label}</button>
                ))}
                <span className="self-center text-[11px] text-slate-500">Web Ports sets 80–8443; use target service ports as needed (common: 80,443,8080,8443).</span>
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Workers (max 512)</label>
              <input
                type="number"
                min={1}
                max={512}
                value={workers}
                onChange={(e) => setWorkers(Number(e.target.value))}
                disabled={isScanning}
                className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Timeout (ms, max 30,000)</label>
              <input
                type="number"
                min={1}
                max={30000}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value))}
                disabled={isScanning}
                className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber-900/60 bg-amber-950/20 p-3 text-xs leading-relaxed text-slate-300">
            <input
              type="checkbox"
              checked={scopeConfirmed}
              onChange={(e) => setScopeConfirmed(e.target.checked)}
              disabled={isScanning}
              className="mt-0.5 accent-emerald-500"
            />
            <span>
              <span className="font-semibold text-amber-200">Scope confirmation required.</span>{' '}
              I own or have permission to scan this exact target and port range. Authorized private and lab targets are allowed.
            </span>
          </label>

          {/* Action Buttons & Progress */}
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
            {!isScanning ? (
              <button
                onClick={handleStartScan}
                disabled={!scopeConfirmed}
                className="min-h-11 flex-1 rounded-xl bg-emerald-600 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-400 focus:ring-offset-2 focus:ring-offset-slate-950 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-emerald-600"
              >
                Start Live Scan
              </button>
            ) : (
              <button
                onClick={handleStopScan}
                className="min-h-11 flex-1 rounded-xl bg-rose-600 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-500 focus:outline-none focus:ring-2 focus:ring-rose-400 focus:ring-offset-2 focus:ring-offset-slate-950"
              >
                Stop Scan ({progress}%)
              </button>
            )}

            {findings.length > 0 && (
              <>
                <button
                  onClick={() => ExportPortsCSV(findings)}
                  className="min-h-11 rounded-xl border border-slate-700 bg-slate-800 px-4 py-2.5 text-xs font-semibold hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                >
                  Export CSV
                </button>
                <button
                  onClick={() => ExportJSON('port_scan.json', JSON.stringify(findings))}
                  className="min-h-11 rounded-xl border border-slate-700 bg-slate-800 px-4 py-2.5 text-xs font-semibold hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                >
                  Export JSON
                </button>
              </>
            )}
          </div>

          {/* Progress Bar */}
          {(isScanning || progress > 0) && (
            <div className="w-full bg-slate-900 rounded-full h-2 overflow-hidden border border-slate-800">
              <div
                className="bg-emerald-500 h-2 transition-all duration-200"
                style={{ width: `${progress}%` }}
              />
            </div>
          )}

          {resolvedScanTarget && (
            <p className="text-xs text-slate-500">
              Pinned scan address: <span className="font-mono text-emerald-300">{resolvedScanTarget}</span>
            </p>
          )}
          {scanError && <p className="text-rose-400 text-xs">{scanError}</p>}

          {/* Real-time Results Table */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900">
            <div className="flex flex-col gap-1 border-b border-slate-800 bg-slate-900/80 px-4 py-3 text-xs text-slate-400 sm:flex-row sm:justify-between">
              <span>Live Open Ports & Service Banners</span>
              <span className="text-emerald-400 font-bold">{findings.length} Open Ports Found</span>
            </div>

            <div>
              <table className="responsive-port-table w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400 sticky top-0">
                  <tr>
                    <th className="py-2.5 px-4">PORT</th>
                    <th className="py-2.5 px-4">STATE</th>
                    <th className="py-2.5 px-4">SERVICE</th>
                    <th className="py-2.5 px-4">GRABBED BANNER / VERSION</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {findings.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-slate-500 font-sans">
                        {isScanning ? <Spinner label="Probing ports..." /> : 'No open ports displayed yet. Confirm scope, then start a scan.'}
                      </td>
                    </tr>
                  ) : (
                    findings.map((item) => (
                      <tr key={item.port} className="hover:bg-slate-800/40">
                        <td data-label="Port" className="py-2.5 px-4 font-bold text-emerald-400">{item.port}/tcp</td>
                        <td data-label="State" className="py-2.5 px-4">
                          <span className="bg-emerald-950 text-emerald-400 border border-emerald-800 px-2 py-0.5 rounded text-[10px]">
                            OPEN
                          </span>
                        </td>
                        <td data-label="Service" className="py-2.5 px-4 text-sky-300">{item.service}</td>
                        <td data-label="Banner / version" className="break-all py-2.5 px-4 text-slate-300 sm:truncate sm:break-normal sm:max-w-md">
                          {item.banner || <span className="text-slate-600">-</span>}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
</div>
          </div>

          {/* CIDR /24 Sweep Section */}
          <div className="border-t border-slate-800 pt-4 space-y-4">
            <h3 className="text-sm font-semibold text-slate-300">CIDR /24 Subnet Sweep (Bounded, Opt-in)</h3>
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-slate-900 p-3 sm:grid-cols-3 sm:p-4 xl:grid-cols-6">
              <div className="col-span-full sm:col-span-3 xl:col-span-2">
                <label className="block text-xs text-slate-400 mb-1">Target CIDR (IPv4 /24 only)</label>
                <input
                  value={cidrTarget}
                  onChange={(e) => { setCidrTarget(e.target.value); setCidrScopeConfirmed(false); }}
                  disabled={isCIDRScanning}
                  placeholder="192.168.1.0/24"
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Start Port</label>
                <input
                  type="number"
                  value={cidrStartPort}
                  onChange={(e) => { setCidrStartPort(Number(e.target.value)); setCidrScopeConfirmed(false); }}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">End Port</label>
                <input
                  type="number"
                  value={cidrEndPort}
                  onChange={(e) => { setCidrEndPort(Number(e.target.value)); setCidrScopeConfirmed(false); }}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Workers (max 50)</label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={cidrWorkers}
                  onChange={(e) => setCidrWorkers(Number(e.target.value))}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Timeout (ms, max 30,000)</label>
                <input
                  type="number"
                  min={1}
                  max={30000}
                  value={cidrTimeoutMs}
                  onChange={(e) => setCidrTimeoutMs(Number(e.target.value))}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">RPS (0 = unlimited, max 50)</label>
                <input
                  type="number"
                  min={0}
                  max={50}
                  value={cidrRps}
                  onChange={(e) => setCidrRps(Number(e.target.value))}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                  title="Requests per second cap for port connections"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Jitter (ms, 0-5000)</label>
                <input
                  type="number"
                  min={0}
                  max={5000}
                  value={cidrJitterMs}
                  onChange={(e) => setCidrJitterMs(Number(e.target.value))}
                  disabled={isCIDRScanning}
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                  title="Random extra delay per connection to avoid rate limits"
                />
              </div>
            </div>

            <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber-900/60 bg-amber-950/20 p-3 text-xs leading-relaxed text-slate-300">
              <input
                type="checkbox"
                checked={cidrScopeConfirmed}
                onChange={(e) => setCidrScopeConfirmed(e.target.checked)}
                disabled={isCIDRScanning}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <span className="font-semibold text-amber-200">Scope confirmation required.</span>{' '}
                I own or have permission to scan this entire /24 CIDR range and port range. Authorized private and lab networks only.
              </span>
            </label>

            {/* Action Buttons & Progress */}
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
              {!isCIDRScanning ? (
                <button
                  onClick={handleStartCIDRSweep}
                  disabled={!cidrScopeConfirmed}
                  className="min-h-11 flex-1 rounded-xl bg-emerald-600 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-400 focus:ring-offset-2 focus:ring-offset-slate-950 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-emerald-600"
                >
                  Start CIDR /24 Sweep
                </button>
              ) : (
                <button
                  onClick={handleStopCIDRSweep}
                  className="min-h-11 flex-1 rounded-xl bg-rose-600 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-500 focus:outline-none focus:ring-2 focus:ring-rose-400 focus:ring-offset-2 focus:ring-offset-slate-950"
                >
                  Stop Sweep ({cidrProgress}%)
                </button>
              )}

              {cidrResults && cidrResults.liveHosts > 0 && (
                <>
                  <button
                    onClick={() => ExportJSON(`cidr_sweep_${cidrTarget.replace(/\//g, '_')}.json`, JSON.stringify(cidrResults))}
                    className="min-h-11 rounded-xl border border-slate-700 bg-slate-800 px-4 py-2.5 text-xs font-semibold hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                  >
                    Export JSON
                  </button>
                </>
              )}
            </div>

            {/* Progress Bar */}
            {(isCIDRScanning || cidrProgress > 0) && (
              <div className="w-full bg-slate-900 rounded-full h-2 overflow-hidden border border-slate-800">
                <div
                  className="bg-emerald-500 h-2 transition-all duration-200"
                  style={{ width: `${cidrProgress}%` }}
                />
              </div>
            )}

            {cidrError && <p className="text-rose-400 text-xs">{cidrError}</p>}

            {/* CIDR Sweep Results */}
            {cidrResults && (
              <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900">
                <div className="flex flex-col gap-1 border-b border-slate-800 bg-slate-900/80 px-4 py-3 text-xs text-slate-400 sm:flex-row sm:justify-between">
                  <span>CIDR Sweep Results · {cidrResults.cidr}</span>
                  <span className="text-emerald-400 font-bold">
                    {cidrResults.liveHosts} Live Hosts / {cidrResults.scanned} Scanned
                  </span>
                </div>
                <div className="max-h-96 overflow-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950 text-slate-400 sticky top-0">
                      <tr>
                        <th className="py-2.5 px-4">IP</th>
                        <th className="py-2.5 px-4">HOSTNAME</th>
                        <th className="py-2.5 px-4">OPEN PORTS</th>
                        <th className="py-2.5 px-4">SERVICES / BANNERS</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono">
                      {(cidrResults.hosts ?? []).length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-8 text-center text-slate-500 font-sans">
                            {isCIDRScanning ? <Spinner label="Sweeping subnet..." /> : 'No live hosts found.'}
                          </td>
                        </tr>
                      ) : (
                        (cidrResults.hosts ?? [])
                          .filter((h) => (h.ports?.length ?? 0) > 0)
                          .map((host) => (
                            <tr key={host.ip} className="hover:bg-slate-800/40">
                              <td data-label="IP" className="py-2.5 px-4 font-bold text-emerald-400">{host.ip}</td>
                              <td data-label="Hostname" className="py-2.5 px-4 text-sky-300">{host.hostname || <span className="text-slate-600">-</span>}</td>
                              <td data-label="Open Ports" className="py-2.5 px-4 text-amber-300">
                                {(host.ports ?? []).map((p) => p.port).join(', ')}
                              </td>
                              <td data-label="Services" className="break-all py-2.5 px-4 text-slate-300 sm:truncate sm:max-w-md">
                                {(host.ports ?? []).map((p) => (
                                  <div key={p.port} className="whitespace-nowrap">
                                    <span className="text-sky-300">{p.service}</span>:{p.port}/tcp{' '}
                                    {p.banner ? <span className="text-slate-400">{p.banner}</span> : <span className="text-slate-600">-</span>}
                                  </div>
                                ))}
                              </td>
                            </tr>
                          ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

    </>
  );
}
