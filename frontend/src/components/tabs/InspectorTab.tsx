import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface InspectorTabProps {
  activeTab: ActiveTab;
  handleInspect: (...args: any[]) => any;
  handleReplay: (...args: any[]) => any;
  inspectAllowPrivate: boolean;
  inspectError: string;
  inspectHeaders: string;
  inspectMethod: 'GET' | 'HEAD' | 'OPTIONS';
  inspectResult: main.HTTPInspectorResponse | null;
  inspectTimeout: number;
  inspectURL: string;
  isInspecting: boolean;
  parseCustomHeaders: (...args: any[]) => any;
  setInspectAllowPrivate: React.Dispatch<React.SetStateAction<boolean>>;
  setInspectError: React.Dispatch<React.SetStateAction<string>>;
  setInspectHeaders: React.Dispatch<React.SetStateAction<string>>;
  setInspectMethod: React.Dispatch<React.SetStateAction<'GET' | 'HEAD' | 'OPTIONS'>>;
  setInspectResult: React.Dispatch<React.SetStateAction<main.HTTPInspectorResponse | null>>;
  setInspectTimeout: React.Dispatch<React.SetStateAction<number>>;
  setInspectURL: React.Dispatch<React.SetStateAction<string>>;
}

export function InspectorTab({ activeTab, handleInspect, handleReplay, inspectAllowPrivate, inspectError, inspectHeaders, inspectMethod, inspectResult, inspectTimeout, inspectURL, isInspecting, parseCustomHeaders, setInspectAllowPrivate, setInspectError, setInspectHeaders, setInspectMethod, setInspectResult, setInspectTimeout, setInspectURL }: InspectorTabProps) {
  return (
    <>
      {activeTab === 'inspector' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h2 className="text-sm font-bold">Raw HTTP Inspector & Bounded Replay</h2>
            <p className="text-xs text-slate-400">Inspect raw request/response headers and body for any URL. Replay with modified headers/method within the same host/port scope. Safe methods only (GET, HEAD, OPTIONS).</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold">Inspect URL</h3>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="col-span-2 sm:col-span-3">
                <label className="block text-xs text-slate-400 mb-1">URL</label>
                <input
                  value={inspectURL}
                  onChange={(e) => setInspectURL(e.target.value)}
                  placeholder="https://example.com/path?query=value"
                  className="min-w-0 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm outline-none transition focus:border-emerald-500"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Method</label>
                <select value={inspectMethod} onChange={(e) => setInspectMethod(e.target.value as 'GET' | 'HEAD' | 'OPTIONS')} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none focus:border-emerald-500">
                  <option value="GET">GET</option>
                  <option value="HEAD">HEAD</option>
                  <option value="OPTIONS">OPTIONS</option>
                </select>
              </div>
              <div className="col-span-2 sm:col-span-3">
                <label className="block text-xs text-slate-400 mb-1">Headers (one per line: Key: Value)</label>
                <textarea
                  value={inspectHeaders}
                  onChange={(e) => setInspectHeaders(e.target.value)}
                  placeholder="Authorization: Bearer token\nX-Custom-Header: value"
                  rows={3}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500 font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Timeout (s)</label>
                <input
                  type="number"
                  min={3}
                  max={60}
                  value={inspectTimeout}
                  onChange={(e) => setInspectTimeout(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2.5 text-sm outline-none focus:border-emerald-500"
                />
              </div>
              <div>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                  <input type="checkbox" checked={inspectAllowPrivate} onChange={(e) => setInspectAllowPrivate(e.target.checked)} className="accent-emerald-500" />
                  <span>Allow private/loopback targets</span>
                </label>
              </div>
              <div className="flex flex-wrap gap-2">
                <button onClick={handleInspect} disabled={isInspecting || !inspectURL.trim()} className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-40">{isInspecting ? 'Inspecting...' : 'Inspect'}</button>
                <button onClick={() => { setInspectURL(''); setInspectHeaders(''); setInspectResult(null); setInspectError(''); }} className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-semibold text-slate-300 hover:bg-slate-700">Clear</button>
              </div>
              {inspectError && <p className="text-rose-400 text-xs">{inspectError}</p>}
            </div>
          </div>

          {inspectResult && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
              <h3 className="text-sm font-bold">Inspection Result</h3>
              <div className="space-y-3">
                {inspectResult.Request && (
                  <details className="rounded-lg border border-slate-800 bg-slate-950">
                    <summary className="p-3 cursor-pointer font-semibold text-emerald-300">REQUEST {inspectResult.Request.Method} {inspectResult.Request.URL}</summary>
                    <div className="px-3 pb-3 space-y-1 font-mono text-[11px] text-slate-300">
                      {Object.entries(inspectResult.Request.Headers).map(([k, v]) => (
                        <div key={k} className="border-b border-slate-800 py-1"><span className="text-slate-500">{k}:</span> {v}</div>
                      ))}
                      {inspectResult.Request.Body && (
                        <div className="mt-2 pt-2 border-t border-slate-800">
                          <div className="text-xs text-slate-500">Body:</div>
                          <pre className="mt-1 whitespace-pre-wrap break-all text-slate-200">{inspectResult.Request.Body}</pre>
                        </div>
                      )}
                    </div>
                  </details>
                )}
                {inspectResult.Response && (
                  <details className="rounded-lg border border-slate-800 bg-slate-950">
                    <summary className="p-3 cursor-pointer font-semibold text-emerald-300">RESPONSE HTTP/1.1 {inspectResult.Response.StatusCode} {inspectResult.Response.BodyTruncated ? '(body truncated to 64 KiB)' : ''}</summary>
                    <div className="px-3 pb-3 space-y-1 font-mono text-[11px] text-slate-300">
                      {Object.entries(inspectResult.Response.Headers).map(([k, v]) => (
                        <div key={k} className="border-b border-slate-800 py-1"><span className="text-slate-500">{k}:</span> {v}</div>
                      ))}
                      <div className="mt-2 pt-2 border-t border-slate-800">
                        <div className="text-xs text-slate-500">Body:</div>
                        <pre className="mt-1 whitespace-pre-wrap break-all text-slate-200">{inspectResult.Response.Body || '(empty)'}</pre>
                      </div>
                      {inspectResult.Response.TLS && (
                        <div className="mt-2 pt-2 border-t border-slate-800 text-xs">
                          <div className="text-sky-400">TLS: {inspectResult.Response.TLS.Version} {inspectResult.Response.TLS.CipherSuite} (verified: {inspectResult.Response.TLS.Verified ? 'yes' : 'no'})</div>
                          <div className="text-slate-400">Subject: {inspectResult.Response.TLS.Subject}</div>
                          <div className="text-slate-400">Issuer: {inspectResult.Response.TLS.Issuer}</div>
                          <div className="text-slate-400">Expires: {inspectResult.Response.TLS.ExpiresAt} ({inspectResult.Response.TLS.DaysRemaining} days)</div>
                        </div>
                      )}
                    </div>
                  </details>
                )}
              </div>

              <div className="pt-4 border-t border-slate-800">
                <h4 className="text-xs font-semibold text-slate-400 mb-2">Bounded Replay (same host/port scope)</h4>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <button
                    onClick={() => handleReplay({ method: 'HEAD' })}
                    className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700"
                  >
                    Replay as HEAD
                  </button>
                  <button
                    onClick={() => handleReplay({ method: 'OPTIONS' })}
                    className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700"
                  >
                    Replay as OPTIONS
                  </button>
                  <button
                    onClick={() => handleReplay({ headers: { ...parseCustomHeaders(inspectHeaders), 'X-Test-Replay': 'true' } })}
                    className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700"
                  >
                    Replay + Test Header
                  </button>
                  <button
                    onClick={() => handleReplay({ headers: { ...parseCustomHeaders(inspectHeaders), 'User-Agent': 'Codexa Replay Test' } })}
                    className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold hover:bg-slate-700"
                  >
                    Replay + Custom UA
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

    </>
  );
}
