import React from 'react';
import { Spinner } from '../ui';
import { ExportJSON, ExportText, ExportPDF } from '../../../wailsjs/go/main/App';
import { main } from '../../../wailsjs/go/models';
import { verificationCommands } from '../../lib/verification';
import { ActiveTab } from '../../lib/nav';
import { ScanProfileId, WEB_AUDIT_PRESETS, matchWebAuditPreset } from '../../lib/presets';
import { ScanProfileSelector } from '../ScanProfileSelector';
import { SeverityFilterChips } from './FindingDrawer';
import { SeverityFilter, applySeverityFilterToResults, filterFindingsBySeverity } from '../../lib/severityFilter';

export interface AnalyzerTabProps {
  activeTab: ActiveTab;
  allowPrivateHTTPTargets: boolean;
  buildWebAuditHTML: (...args: any[]) => any;
  buildWebAuditMarkdown: (...args: any[]) => any;
  bulkUrls: string;
  copiedVerificationCommand: string;
  customHeaders: string;
  excludeFileName: string;
  getGradeColor: (...args: any[]) => any;
  getSeverityColor: (...args: any[]) => any;
  handleBulkAnalyze: (...args: any[]) => any;
  httpDelayMs: number;
  httpError: string;
  httpJitterMs: number;
  httpResults: main.BulkHeaderResult[];
  httpRps: number;
  httpThreads: number;
  isAnalyzing: boolean;
  isPaused: boolean;
  loadRuleFile: (...args: any[]) => any;
  openFindingGuide: (...args: any[]) => any;
  proxyURL: string;
  requestTimeout: number;
  requestUserAgent: string;
  scopeFileName: string;
  setAllowPrivateHTTPTargets: React.Dispatch<React.SetStateAction<boolean>>;
  setBulkUrls: React.Dispatch<React.SetStateAction<string>>;
  setCopiedVerificationCommand: React.Dispatch<React.SetStateAction<string>>;
  setCustomHeaders: React.Dispatch<React.SetStateAction<string>>;
  setExcludeFileName: React.Dispatch<React.SetStateAction<string>>;
  setExcludeFileText: React.Dispatch<React.SetStateAction<string>>;
  setHttpDelayMs: React.Dispatch<React.SetStateAction<number>>;
  setHttpJitterMs: React.Dispatch<React.SetStateAction<number>>;
  setHttpRps: React.Dispatch<React.SetStateAction<number>>;
  setHttpThreads: React.Dispatch<React.SetStateAction<number>>;
  setProxyURL: React.Dispatch<React.SetStateAction<string>>;
  setRequestTimeout: React.Dispatch<React.SetStateAction<number>>;
  setRequestUserAgent: React.Dispatch<React.SetStateAction<string>>;
  setScopeFileName: React.Dispatch<React.SetStateAction<string>>;
  setScopeFileText: React.Dispatch<React.SetStateAction<string>>;
  togglePause: (...args: any[]) => any;
}

export function AnalyzerTab({ activeTab, allowPrivateHTTPTargets, buildWebAuditHTML, buildWebAuditMarkdown, bulkUrls, copiedVerificationCommand, customHeaders, excludeFileName, getGradeColor, getSeverityColor, handleBulkAnalyze, httpDelayMs, httpError, httpJitterMs, httpResults, httpRps, httpThreads, isAnalyzing, isPaused, loadRuleFile, openFindingGuide, proxyURL, requestTimeout, requestUserAgent, scopeFileName, setAllowPrivateHTTPTargets, setBulkUrls, setCopiedVerificationCommand, setCustomHeaders, setExcludeFileName, setExcludeFileText, setHttpDelayMs, setHttpJitterMs, setHttpRps, setHttpThreads, setProxyURL, setRequestTimeout, setRequestUserAgent, setScopeFileName, setScopeFileText, togglePause }: AnalyzerTabProps) {
  // Profile is derived from the current option values: applying a preset
  // fills the fields, and editing any of them switches back to Custom.
  const auditProfile = matchWebAuditPreset({ httpThreads, httpDelayMs, httpRps, httpJitterMs, requestTimeout });
  const applyAuditProfile = (id: ScanProfileId) => {
    const preset = WEB_AUDIT_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setHttpThreads(preset.httpThreads);
    setHttpDelayMs(preset.httpDelayMs);
    setHttpRps(preset.httpRps);
    setHttpJitterMs(preset.httpJitterMs);
    setRequestTimeout(preset.requestTimeout);
  };
  const [severityFilter, setSeverityFilter] = React.useState<SeverityFilter>('all');
  const allFindings = httpResults.flatMap((res) => res.findings ?? []);
  const exportResults = applySeverityFilterToResults(httpResults, severityFilter);
  const activePreset = WEB_AUDIT_PRESETS.find((p) => p.id === auditProfile);
  const profileSummary = activePreset
    ? `${activePreset.summaryEn} ${activePreset.summaryMy} Values stay editable below; editing switches to Custom · စိတ်ကြိုက်။ Timeout is shared with the Path Fuzzer.`
    : `Custom · စိတ်ကြိုက်: concurrency ${httpThreads}, delay ${httpDelayMs} ms, RPS ${httpRps === 0 ? 'unlimited' : httpRps}, jitter ${httpJitterMs} ms, timeout ${requestTimeout} s. Pick Quick / Full / Stealth to fill preset values.`;
  return (
    <>
      {activeTab === 'analyzer' && (
        <div className="space-y-4">
          <div className="bg-slate-900 p-4 rounded-xl border border-slate-800 space-y-3">
            <ScanProfileSelector
              heading="Audit profile · စစ်ဆေးပုံစံ"
              presets={WEB_AUDIT_PRESETS}
              selection={auditProfile}
              onSelect={applyAuditProfile}
              disabled={isAnalyzing}
              summary={profileSummary}
            />
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <label className="text-xs text-slate-400">Authorized HTTP/HTTPS URLs (one per line, max 100)</label>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Concurrency</span><input type="number" min={1} max={20} value={httpThreads} onChange={(e)=>setHttpThreads(Number(e.target.value))} disabled={isAnalyzing} className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-center text-xs text-slate-200" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Delay (ms)</span><input type="number" min={0} max={5000} step={50} value={httpDelayMs} onChange={(e)=>setHttpDelayMs(Number(e.target.value))} disabled={isAnalyzing} className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-center text-xs text-slate-200" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>RPS</span><input type="number" min={0} max={50} value={httpRps} onChange={(e)=>setHttpRps(Number(e.target.value))} disabled={isAnalyzing} className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-center text-xs text-slate-200" title="Requests per second cap (0 = unlimited)" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-400"><span>Jitter (ms)</span><input type="number" min={0} max={5000} step={50} value={httpJitterMs} onChange={(e)=>setHttpJitterMs(Number(e.target.value))} disabled={isAnalyzing} className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-center text-xs text-slate-200" /></label>
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <label className="text-xs text-slate-400">User-Agent preset
                <select value={requestUserAgent} onChange={(e)=>setRequestUserAgent(e.target.value)} disabled={isAnalyzing} className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs text-slate-200">
                  <option value="">Default (Codexa Scanner)</option>
                  <option value="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36">Browser-like (Chrome)</option>
                  <option value="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)">Crawler-like (Googlebot)</option>
                  <option value="curl/8.7.1">CLI (curl)</option>
                </select>
              </label>
              <label className="text-xs text-slate-400">Timeout preset
                <select value={requestTimeout} onChange={(e)=>setRequestTimeout(Number(e.target.value))} disabled={isAnalyzing} className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-2 text-xs text-slate-200">
                  <option value={5}>5s</option><option value={10}>10s (default)</option><option value={20}>20s</option><option value={30}>30s</option>
                </select>
              </label>
              <div className="flex items-end gap-2 sm:col-span-2">
                <button type="button" onClick={togglePause} className={`min-h-10 rounded-lg border px-3 py-2 text-xs font-semibold ${isPaused ? 'border-amber-700 bg-amber-950/40 text-amber-300' : 'border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700'}`}>{isPaused ? 'Resume scans' : 'Pause scans'}</button>
                <span className="text-[11px] text-slate-500">Applies to Web Audit &amp; Path Fuzzer.</span>
              </div>
            </div>

            <details className="rounded-lg border border-slate-800 bg-slate-950/40">
              <summary className="cursor-pointer select-none px-3 py-2 text-xs font-semibold text-slate-300 hover:text-slate-100">
                Authorized session headers (optional, one-shot scope)
              </summary>
              <div className="space-y-2 border-t border-slate-800 p-3">
                <textarea
                  rows={3}
                  value={customHeaders}
                  onChange={(e) => setCustomHeaders(e.target.value)}
                  disabled={isAnalyzing}
                  placeholder={'Authorization: Bearer ***\nCookie: session=***\nX-API-Key: ***'}
                  className="min-h-24 w-full resize-y rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                />
                <p className="text-[11px] leading-relaxed text-slate-500">
                  One line per header as <code className="text-slate-400">Name: value</code>. For authorized authenticated testing only. Sensitive header values (Authorization, Cookie, X-API-Key, etc.) are redacted before persistence and export; hop-by-hop and transport-controlled headers are ignored. This is a per-run opt-in and does not change target-scope validation.
                </p>
              </div>
            </details>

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
                    disabled={isAnalyzing}
                    placeholder="http://127.0.0.1:8080  |  socks5://127.0.0.1:1080  |  https://proxy.example:8443"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
                  />
                </label>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  Route Web Audit & Path Fuzzer traffic through a local inspection proxy (e.g., Burp, OWASP ZAP, mitmproxy). Supported schemes: <code className="text-slate-400">http</code>, <code className="text-slate-400">https</code>, <code className="text-slate-400">socks5</code>, <code className="text-slate-400">socks5h</code>. No embedded credentials in proxy URL; use the headers section above for Proxy-Authorization if needed. This is a per-run opt-in; target scope validation and private-network checks still apply.
                </p>
              </div>
            </details>

            <textarea
              rows={4}
              value={bulkUrls}
              onChange={(e) => { setBulkUrls(e.target.value); setAllowPrivateHTTPTargets(false); }}
              placeholder="https://your-authorized-site.example&#10;http://your-lab-host.example"
              className="min-h-28 w-full resize-y rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono outline-none transition focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20"
            />

            <div className="grid gap-2 sm:grid-cols-2">
              <label className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
                Scope file <span className="text-slate-600">(scope.txt, optional)</span>
                <input type="file" accept=".txt,text/plain" disabled={isAnalyzing} onChange={(e) => void loadRuleFile(e.target.files?.[0], setScopeFileText, setScopeFileName)} className="mt-2 block w-full text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-[11px] file:text-slate-200" />
                <span className="mt-2 block break-all text-[11px] text-emerald-400">{scopeFileName || 'No scope file loaded'}</span>
                <span className="mt-1 block text-[11px] text-slate-600">Only matching hostnames are scanned. Supports exact hosts and *.example.com.</span>
              </label>
              <label className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
                Exclusion file <span className="text-slate-600">(exclude.txt, optional)</span>
                <input type="file" accept=".txt,text/plain" disabled={isAnalyzing} onChange={(e) => void loadRuleFile(e.target.files?.[0], setExcludeFileText, setExcludeFileName)} className="mt-2 block w-full text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-[11px] file:text-slate-200" />
                <span className="mt-2 block break-all text-[11px] text-amber-300">{excludeFileName || 'No exclusion file loaded'}</span>
                <span className="mt-1 block text-[11px] text-slate-600">Matching hosts are skipped. Blank lines and # comments are ignored.</span>
              </label>
            </div>

            <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber-900/60 bg-amber-950/20 p-3 text-xs leading-relaxed text-slate-300">
              <input
                type="checkbox"
                checked={allowPrivateHTTPTargets}
                onChange={(e) => setAllowPrivateHTTPTargets(e.target.checked)}
                disabled={isAnalyzing}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <span className="font-semibold text-amber-200">Private/lab access (optional).</span>{' '}
                Allow authorized RFC1918, IPv6 ULA, and loopback targets for this analysis. Link-local and reserved/special-use addresses stay blocked.
              </span>
            </label>
            <p className="text-[11px] leading-relaxed text-slate-500">
              Bounded active requests: main GET, observed redirects, and read-only security.txt/robots.txt fetches. Passive analysis: findings and clues derived from observed responses. Redirects stay on each URL’s hostname and allowed ports; cross-host redirects and HTTPS-to-HTTP downgrades are blocked. HTTP-to-HTTPS on standard ports is allowed.
            </p>
            {httpError && <p role="alert" className="rounded-lg border border-rose-800 bg-rose-950/50 px-3 py-2 text-xs text-rose-300">{httpError}</p>}

            <div className="flex flex-wrap gap-2">
              <button
                onClick={handleBulkAnalyze}
                disabled={isAnalyzing}
                className="flex-1 min-w-[180px] bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-700 text-white font-semibold py-2 rounded-lg text-xs transition"
              >
                {isAnalyzing ? <Spinner label="Analyzing Targets..." /> : 'Analyze All Targets'}
              </button>

              {httpResults.length > 0 && (
                <>
                  <button
                    onClick={() => ExportJSON('http_security_audit.json', JSON.stringify(exportResults))}
                    className="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 rounded-lg text-xs font-semibold"
                  >
                    Export JSON
                  </button>
                  <button
                    onClick={() => ExportText('http_security_audit.html', buildWebAuditHTML(exportResults), 'HTML Files (*.html)', '*.html')}
                    className="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 rounded-lg text-xs font-semibold"
                  >
                    Export HTML
                  </button>
                  <button
                    onClick={() => ExportText('http_security_audit.md', buildWebAuditMarkdown(exportResults), 'Markdown Files (*.md)', '*.md')}
                    className="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 rounded-lg text-xs font-semibold"
                  >
                    Export Markdown
                  </button>
                  <button
                    onClick={() => ExportPDF('http_security_audit.pdf', JSON.stringify(exportResults))}
                    className="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 rounded-lg text-xs font-semibold"
                  >
                    Export PDF
                  </button>
                </>
              )}
            </div>
          </div>

          {allFindings.length > 0 && (
            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Filter findings by severity · ပြင်းထန်မှုအလိုက် စစ်ထုတ်ရန် (exports follow this filter)</div>
              <SeverityFilterChips findings={allFindings} lang="en" value={severityFilter} onChange={setSeverityFilter} />
            </div>
          )}

          {/* Results Cards */}
          <div className="space-y-3">
            {httpResults.map((res, idx) => (
              <div key={idx} className="min-w-0 space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-3 sm:p-4">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex min-w-0 flex-wrap items-center gap-2 sm:gap-3">
                    <span className="min-w-0 break-all font-mono text-sm font-bold text-slate-200">{res.url}</span>
                    {!res.error && (
                      <span className="text-xs bg-slate-800 text-slate-300 px-2 py-0.5 rounded">
                        HTTP {res.statusCode}
                      </span>
                    )}
                    {res.assessment && (
                      <span className="text-[10px] rounded border border-sky-900 bg-sky-950/40 px-2 py-0.5 text-sky-300">
                        {res.assessment}
                      </span>
                    )}
                  </div>
                  {!res.error && (
                    <span className={`px-2.5 py-0.5 rounded border text-xs font-bold ${getGradeColor(res.grade)}`}>
                      Grade {res.grade} · Risk {res.riskScore}/100
                    </span>
                  )}
                </div>

                {res.error ? (
                  <>
                    <p className="text-rose-400 text-xs">{res.error}</p>
                    {filterFindingsBySeverity(res.findings, severityFilter).map((finding) => (
                      <div key={finding.id} className={`rounded-lg border p-3 ${getSeverityColor(finding.severity)}`}>
                        <div className="flex items-center gap-2 text-xs font-bold uppercase">
                          <span>{finding.severity}</span><span>{finding.title}</span>
                        </div>
                        <p className="mt-1 text-xs text-slate-300">{finding.description}</p>
                        <p className="mt-1 text-xs text-slate-400">Fix: {finding.recommendation}</p>
                      </div>
                    ))}
                  </>
                ) : (
                  <>
                    <div className="flex flex-wrap gap-x-4 gap-y-2 text-xs text-slate-400">
                      <span>Title: <strong className="text-slate-200">{res.title || 'N/A'}</strong></span>
                      <span>Server: <strong className="text-amber-300">{res.server || 'Hidden'}</strong></span>
                      {res.finalUrl && res.finalUrl !== res.url && <span>Final URL: <strong className="text-slate-200">{res.finalUrl}</strong></span>}
                      {res.poweredBy && (
                        <span>Powered-By: <strong className="text-amber-300">{res.poweredBy}</strong></span>
                      )}
                    </div>
                    {res.redirects && res.redirects.length > 0 && (
                      <details className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <summary className="cursor-pointer text-xs font-semibold text-slate-300">Redirect chain ({res.redirects.length} hop{res.redirects.length === 1 ? '' : 's'})</summary>
                        <div className="mt-2 space-y-2">
                          {res.redirects.map((hop, hopIndex) => (
                            <div key={`${hop.from}-${hop.to}-${hopIndex}`} className="rounded border border-slate-800 px-2 py-2 text-[11px]">
                              <div className="text-amber-300">HTTP {hop.statusCode || 'redirect'}</div>
                              <div className="break-all text-slate-400">{hop.from}</div>
                              <div className="text-slate-600">â†“</div>
                              <div className="break-all text-slate-200">{hop.to}</div>
                            </div>
                          ))}
                        </div>
                      </details>
                    )}

                    {(res.technologies?.length || res.edgeServices?.length) ? (
                      <div className="flex flex-wrap gap-1.5 text-[10px]">
                        {res.technologies?.map((technology) => <span key={technology} className="rounded border border-sky-900 bg-sky-950/50 px-2 py-1 text-sky-300">{technology}</span>)}
                        {res.edgeServices?.map((edge) => <span key={edge} className="rounded border border-violet-900 bg-violet-950/50 px-2 py-1 text-violet-300">Edge/WAF clue: {edge}</span>)}
                      </div>
                    ) : null}

                    {res.wafDetections && res.wafDetections.length > 0 ? (
                      <div className="rounded-lg border border-amber-900 bg-amber-950/30 p-3 space-y-2">
                        <div className="text-[11px] font-semibold uppercase tracking-wide text-amber-300">WAF / CDN Detection ({res.wafDetections.length})</div>
                        {res.wafDetections.map((waf) => (
                          <div key={waf.name} className="rounded border border-amber-800 bg-amber-950/50 p-2 space-y-1">
                            <div className="flex items-center gap-2 text-xs">
                              <span className="font-bold uppercase">{waf.category}</span>
                              <span className="text-amber-200">{waf.name}</span>
                              <span className={`rounded px-1.5 py-0.5 text-[10px] ${waf.confidence === 'high' ? 'bg-emerald-900 text-emerald-300' : waf.confidence === 'medium' ? 'bg-amber-900 text-amber-300' : 'bg-slate-700 text-slate-300'}`}>
                                {waf.confidence}
                              </span>
                            </div>
                            {waf.headers?.length && <div className="text-[10px] text-slate-400">Headers: {waf.headers.join(', ')}</div>}
                            {waf.cookies?.length && <div className="text-[10px] text-slate-400">Cookies: {waf.cookies.join(', ')}</div>}
                            {waf.bodyMatches?.length && <div className="text-[10px] text-slate-400">Body matches: {waf.bodyMatches.join(', ')}</div>}
                            {waf.note && <div className="text-[10px] text-slate-300">{waf.note}</div>}
                          </div>
                        ))}
                      </div>
                    ) : null}

                    {res.tls && (
                      <div className="rounded-lg border border-emerald-900 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200 space-y-1">
                        <div>TLS {res.tls.version} · {res.tls.cipherSuite} · {res.tls.verified ? 'Certificate verified' : 'Certificate not verified'}</div>
                        <div>{res.tls.verificationSummary || (res.tls.verified ? 'Verified by system trust store' : 'Not verified by system trust store')}</div>
                        <div>Leaf: {res.tls.subject || 'unknown'} · Issuer: {res.tls.issuer || 'unknown'}</div>
                        <div>Valid: {res.tls.notBefore ? new Date(res.tls.notBefore).toLocaleDateString() : 'n/a'} – {new Date(res.tls.expiresAt).toLocaleDateString()} ({res.tls.daysRemaining} days remaining) · SANs: {res.tls.sanCount ?? 0}</div>
                        {res.tls.chainSubjects?.length ? <div className="text-emerald-300/90">Presented chain: {res.tls.chainSubjects.join(' â†’ ')}</div> : null}
                      </div>
                    )}

                    <div className="flex flex-wrap gap-1.5 text-[10px]">
                      <span className="text-slate-500">Checked:</span>
                      {res.present && Object.keys(res.present).map((header) => (
                        <span key={header} className="rounded border border-emerald-900 bg-emerald-950/50 px-2 py-0.5 text-emerald-300">{header}</span>
                      ))}
                      {res.missing?.map((header) => (
                        <span key={header} className="rounded border border-rose-900 bg-rose-950/40 px-2 py-0.5 text-rose-300">Missing: {header}</span>
                      ))}
                    </div>

                    {res.findings?.length ? (
                      <div className="space-y-2 pt-1">
                        <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Passive findings ({filterFindingsBySeverity(res.findings, severityFilter).length} of {res.findings.length})</div>
                        {filterFindingsBySeverity(res.findings, severityFilter).map((finding) => (
                          <div key={finding.id} className={`rounded-lg border p-3 ${getSeverityColor(finding.severity)}`}>
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2 text-xs font-bold uppercase">
                                <span>{finding.severity}</span><span>{finding.title}</span>
                              </div>
                              <button type="button" onClick={() => openFindingGuide(finding.id, res)} className="rounded border border-slate-600 bg-slate-900/60 px-2 py-1 text-[11px] font-semibold text-emerald-300 hover:bg-slate-800">Why &amp; how to fix</button>
                            </div>
                            <p className="mt-1 text-xs text-slate-300">{finding.description}</p>
                            {finding.evidence && <p className="mt-1 break-all text-[11px] text-slate-400">Evidence: {finding.evidence}</p>}
                            <p className="mt-1 text-xs text-slate-400">Fix: {finding.recommendation}</p>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-emerald-400">No issues found by these passive checks. This is not proof that the site is vulnerability-free.</p>
                    )}

                    {verificationCommands(res).length > 0 && (
                      <details className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <summary className="cursor-pointer text-xs font-semibold text-slate-300">Safe CLI verification commands (copy only)</summary>
                        <p className="mt-2 text-[11px] text-slate-500">Read-only diagnostics derived from observed findings. Codexa Scanner does not run these commands; review scope and targets before use.</p>
                        <div className="mt-2 space-y-2">
                          {verificationCommands(res).map(({ label, command }) => (
                            <div key={label} className="rounded border border-slate-800 p-2">
                              <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-slate-400">
                                <span>{label}</span>
                                <button type="button" onClick={async () => {
                                  try {
                                    await navigator.clipboard.writeText(command);
                                    setCopiedVerificationCommand(command);
                                  } catch {
                                    setCopiedVerificationCommand('');
                                  }
                                }} className="rounded border border-slate-700 px-2 py-1 text-emerald-300 hover:bg-slate-800">
                                  {copiedVerificationCommand === command ? 'Copied' : 'Copy'}
                                </button>
                              </div>
                              <code className="block break-all text-[11px] text-slate-200">{command}</code>
                            </div>
                          ))}
                        </div>
                      </details>
                    )}

                    {(res.securityTxt || res.robotsTxt) && (
                      <div className="space-y-2 pt-1">
                        <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Resource inspectors</div>
                        {([
                          ['security.txt', res.securityTxt],
                          ['robots.txt', res.robotsTxt],
                        ] as [string, main.WebResourceInspector | undefined][]).map(([label, inspector]) => {
                          if (!inspector) return null;
                          return (
                            <details key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                              <summary className="cursor-pointer text-xs font-semibold text-slate-300">
                                {label}: {inspector.error ? 'error' : inspector.found ? `found (HTTP ${inspector.statusCode})` : `not found${inspector.statusCode ? ` (HTTP ${inspector.statusCode})` : ''}`}
                              </summary>
                              <div className="mt-2 space-y-2 text-xs text-slate-300">
                                <div className="break-all text-[11px] text-slate-400">{inspector.url}</div>
                                {inspector.note && <p className="text-amber-300">{inspector.note}</p>}
                                {inspector.error ? (
                                  <p className="text-rose-300">{inspector.error}</p>
                                ) : inspector.found ? (
                                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-900 p-2 text-[11px] text-slate-200">{inspector.body}</pre>
                                ) : (
                                  <p className="text-slate-400">No readable resource returned at this path.</p>
                                )}
                              </div>
                            </details>
                          );
                        })}
                      </div>
                    )}

                    {res.clientSideAudit && (
                      <details className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <summary className="cursor-pointer text-xs font-semibold text-slate-300">
                          Client-side exposure audit (bounded passive): {res.clientSideAudit.scriptsScanned}/{res.clientSideAudit.scriptsFetched} scripts scanned
                          {res.clientSideAudit.truncated ? ' · capped' : ''}
                        </summary>
                        <div className="mt-2 space-y-3 text-xs text-slate-300">
                          {res.clientSideAudit.notes?.length ? <ul className="list-disc pl-4 text-[11px] text-slate-400">{res.clientSideAudit.notes.map((n, i) => <li key={i}>{n}</li>)}</ul> : null}
                          {res.clientSideAudit.reflectedParamProbe && (
                            <div className="rounded border border-slate-800 bg-slate-900 p-2">
                              <div className="font-semibold text-slate-200">Reflected parameter probe (harmless, passive)</div>
                              <div className="text-[11px] text-slate-400">Result: {res.clientSideAudit.reflectedParamProbe.kind}{res.clientSideAudit.reflectedParamProbe.statusCode ? ` (HTTP ${res.clientSideAudit.reflectedParamProbe.statusCode})` : ''}</div>
                              {res.clientSideAudit.reflectedParamProbe.note && <div className="text-[11px] text-slate-400">{res.clientSideAudit.reflectedParamProbe.note}</div>}
                              {res.clientSideAudit.reflectedParamProbe.context && <div className="text-[11px] text-amber-300">{res.clientSideAudit.reflectedParamProbe.context}</div>}
                            </div>
                          )}
                          {res.clientSideAudit.secretFindings?.length ? (
                            <div>
                              <div className="font-semibold text-rose-300">Secret/token pattern clues (redacted)</div>
                              <div className="mt-1 space-y-1">{res.clientSideAudit.secretFindings.map((c, i) => <div key={i} className="break-all rounded bg-slate-900 p-2 text-[11px]"><span className="text-slate-200">{c.kind}</span>: {c.value} {c.scriptUrl ? <span className="text-slate-500">· {c.scriptUrl}</span> : null}{c.note ? <div className="text-slate-500">{c.note}</div> : null}</div>)}</div>
                            </div>
                          ) : null}
                          {res.clientSideAudit.sourceMapClues?.length ? (
                            <div>
                              <div className="font-semibold text-amber-300">Source map clues</div>
                              <div className="mt-1 space-y-1">{res.clientSideAudit.sourceMapClues.map((c, i) => <div key={i} className="break-all rounded bg-slate-900 p-2 text-[11px]"><div>{c.value}</div>{c.scriptUrl ? <div className="text-slate-500">Script: {c.scriptUrl}</div> : null}<div className="text-slate-400">Reachable: {c.reachable == null ? 'n/a' : c.reachable ? `yes (HTTP ${c.statusCode || 'n/a'})` : `no/not confirmed${c.statusCode ? ` (HTTP ${c.statusCode})` : ''}`}</div>{c.note ? <div className="text-slate-500">{c.note}</div> : null}</div>)}</div>
                            </div>
                          ) : null}
                          {res.clientSideAudit.endpointClues?.length ? (
                            <div>
                              <div className="font-semibold text-sky-300">API/BaaS endpoint clues</div>
                              <div className="mt-1 flex flex-wrap gap-1">{res.clientSideAudit.endpointClues.slice(0, 30).map((c, i) => <span key={i} className="break-all rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px]" title={c.note || ''}>{c.kind}: {c.value}</span>)}</div>
                              {res.clientSideAudit.endpointClues.length > 30 && <div className="text-[11px] text-slate-500">+{res.clientSideAudit.endpointClues.length - 30} more in JSON/export</div>}
                            </div>
                          ) : null}
                          {res.clientSideAudit.domSinks?.length ? (
                            <div>
                              <div className="font-semibold text-orange-300">DOM sink clues (passive)</div>
                              <div className="mt-1 space-y-1">{res.clientSideAudit.domSinks.slice(0, 20).map((c, i) => <div key={i} className="break-all rounded bg-slate-900 p-2 text-[11px]"><span className="text-slate-200">{c.value}</span> {c.scriptUrl ? <span className="text-slate-500">· {c.scriptUrl}:{c.line || '?'}</span> : null}{c.context ? <div className="text-slate-500">{c.context}</div> : null}</div>)}</div>
                              {res.clientSideAudit.domSinks.length > 20 && <div className="text-[11px] text-slate-500">+{res.clientSideAudit.domSinks.length - 20} more in JSON/export</div>}
                            </div>
                          ) : null}
                          {!res.clientSideAudit.secretFindings?.length && !res.clientSideAudit.sourceMapClues?.length && !res.clientSideAudit.endpointClues?.length && !res.clientSideAudit.domSinks?.length && <div className="text-[11px] text-slate-500">No client-side clue patterns matched by these bounded passive checks.</div>}
                        </div>
                      </details>
                    )}

                    {res.missing && res.missing.length > 0 && (
                      <div className="pt-1 flex flex-wrap gap-1.5">
                        <span className="text-[11px] text-slate-500 mr-1">Missing Headers:</span>
                        {res.missing.map((h) => (
                          <span key={h} className="text-[10px] bg-rose-950/70 text-rose-300 border border-rose-800/60 px-2 py-0.5 rounded font-mono">
                            {h}
                          </span>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  );
}
