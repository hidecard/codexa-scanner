import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface FuzzerTabProps {
  activeTab: ActiveTab;
  fuzzBaseURL: string;
  fuzzConcurrency: number;
  fuzzDelayMs: number;
  fuzzJitterMs: number;
  fuzzResult: main.PathFuzzResult | null;
  fuzzRps: number;
  fuzzWordlist: string;
  isPaused: boolean;
  isReconBusy: boolean;
  proxyURL: string;
  runPathFuzzer: (...args: any[]) => any;
  setFuzzBaseURL: React.Dispatch<React.SetStateAction<string>>;
  setFuzzConcurrency: React.Dispatch<React.SetStateAction<number>>;
  setFuzzDelayMs: React.Dispatch<React.SetStateAction<number>>;
  setFuzzJitterMs: React.Dispatch<React.SetStateAction<number>>;
  setFuzzRps: React.Dispatch<React.SetStateAction<number>>;
  setFuzzWordlist: React.Dispatch<React.SetStateAction<string>>;
  setProxyURL: React.Dispatch<React.SetStateAction<string>>;
  togglePause: (...args: any[]) => any;
}

export function FuzzerTab({ activeTab, fuzzBaseURL, fuzzConcurrency, fuzzDelayMs, fuzzJitterMs, fuzzResult, fuzzRps, fuzzWordlist, isPaused, isReconBusy, proxyURL, runPathFuzzer, setFuzzBaseURL, setFuzzConcurrency, setFuzzDelayMs, setFuzzJitterMs, setFuzzRps, setFuzzWordlist, setProxyURL, togglePause }: FuzzerTabProps) {
  return (
    <>
      {activeTab === 'fuzzer' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <label className="block text-xs text-slate-400">Authorized base URL</label>
            <input value={fuzzBaseURL} onChange={(e) => setFuzzBaseURL(e.target.value)} placeholder="https://your-site.example" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
            <div className="flex flex-wrap items-center gap-3 justify-between">
              <label className="text-xs text-slate-400">Path wordlist (max 500)</label>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Concurrency</span><input type="number" min={1} max={20} value={fuzzConcurrency} onChange={(e)=>setFuzzConcurrency(Number(e.target.value))} className="w-20 shrink-0 rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Delay (ms)</span><input type="number" min={0} max={5000} step={50} value={fuzzDelayMs} onChange={(e)=>setFuzzDelayMs(Number(e.target.value))} className="w-24 shrink-0 rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>RPS</span><input type="number" min={0} max={50} value={fuzzRps} onChange={(e)=>setFuzzRps(Number(e.target.value))} className="w-16 shrink-0 rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Jitter</span><input type="number" min={0} max={5000} step={50} value={fuzzJitterMs} onChange={(e)=>setFuzzJitterMs(Number(e.target.value))} className="w-20 shrink-0 rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs" /></label>
                <button type="button" onClick={togglePause} className={`min-h-10 rounded-lg border px-3 py-2 text-xs font-semibold ${isPaused ? 'border-amber-700 bg-amber-950/40 text-amber-300' : 'border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700'}`}>{isPaused ? 'Resume' : 'Pause'}</button>
              </div>
            </div>
            <details className="rounded-lg border border-slate-800 bg-slate-950/40">
              <summary className="cursor-pointer select-none px-3 py-2 text-xs font-semibold text-slate-300 hover:text-slate-100">
                Opt-in proxy routing (optional, one-shot scope)
              </summary>
              <div className="space-y-2 border-t border-slate-800 p-3">
                <label className="text-xs text-slate-400">Proxy URL (HTTP/HTTPS/SOCKS5)
                  <input
                    type="text"
                    value={proxyURL}
                    onChange={(e) => setProxyURL(e.target.value)}
                    disabled={isReconBusy}
                    placeholder="http://127.0.0.1:8080  |  socks5://127.0.0.1:1080  |  https://proxy.example:8443"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                  />
                </label>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  Route Path Fuzzer traffic through a local inspection proxy (e.g., Burp, OWASP ZAP, mitmproxy). Supported schemes: <code className="text-slate-400">http</code>, <code className="text-slate-400">https</code>, <code className="text-slate-400">socks5</code>, <code className="text-slate-400">socks5h</code>. No embedded credentials in proxy URL; use the Web Audit headers section for Proxy-Authorization if needed. This is a per-run opt-in; target scope validation and private-network checks still apply.
                </p>
              </div>
            </details>
            <div className="space-y-1">
              <div className="text-[11px] text-slate-500">Framework presets (HEAD-only, bounded; use within authorized scope):</div>
              <div className="flex flex-wrap gap-2">
                {([
                  ['Next.js', '/_next/static/\n/api/health\n/api/auth/session\n/openapi.json\n/robots.txt\n/sitemap.xml'],
                  ['Vite/SPA', '/assets/\n/vite.svg\n/manifest.json\n/robots.txt\n/env.js'],
                  ['Laravel', '/.env\n/.env.example\n/storage/logs/laravel.log\n/telescope\n/api/health\n/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php'],
                  ['Django', '/admin/login/\n/api/\n/__debug__/\n/static/\n/robots.txt'],
                  ['Spring', '/actuator/health\n/actuator/env\n/swagger-ui.html\n/v3/api-docs\n/openapi.json'],
                  ['Env/VCS/API', '/.env\n/.env.local\n/.env.production\n/.git/HEAD\n/docker-compose.yml\n/graphql\n/openapi.json\n/swagger.json'],
                ] as [string, string][]).map(([label, paths]) => (
                  <button key={label} type="button" onClick={() => setFuzzWordlist((prev) => Array.from(new Set([...(prev || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean), ...paths.split(/\r?\n/).map(s => s.trim()).filter(Boolean)])).join('\n'))} className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800">{label}</button>
                ))}
                <button type="button" onClick={() => setFuzzWordlist('/admin\n/dashboard\n/robots.txt\n/.well-known/security.txt')} className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-400 hover:bg-slate-800">Reset default</button>
              </div>
            </div>
            <textarea rows={7} value={fuzzWordlist} onChange={(e) => setFuzzWordlist(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono" />
            <button onClick={runPathFuzzer} disabled={isReconBusy} className="w-full rounded-lg bg-emerald-600 py-2 text-xs font-semibold disabled:bg-slate-700">{isReconBusy ? 'Checking pathsâ€¦' : 'Run HEAD-only Path Checks'}</button>
            <p className="text-[11px] text-slate-500">Sends bounded HEAD requests only, follows no redirects, and never reads or displays response bodies. A randomized missing-path check filters likely catch-all responses.</p>
          </div>
          {fuzzResult && <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900 p-3 sm:p-4">
            {fuzzResult.error && <p className="text-xs text-rose-300">{fuzzResult.error}</p>}
            <h2 className="break-all text-sm font-bold">{fuzzResult.paths.length} candidate paths · {fuzzResult.baseUrl}</h2>
            {fuzzResult.paths.map((item) => <div key={item.url} className="flex flex-wrap justify-between gap-2 rounded bg-slate-950 px-3 py-2 font-mono text-xs"><span className="min-w-0 break-all">{item.url}</span><span className="shrink-0 text-emerald-300">HTTP {item.statusCode} · {item.contentLength >= 0 ? `${item.contentLength} B` : 'size unknown'}</span></div>)}
          </div>}
        </div>
      )}
    </>
  );
}
