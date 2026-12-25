import React, { useState } from 'react';
import { CheckForUpdates } from '../../../wailsjs/go/main/App';
import { BrowserOpenURL } from '../../../wailsjs/runtime/runtime';
import { ActiveTab } from '../../lib/nav';

export interface AboutTabProps {
  activeTab: ActiveTab;
}

export function AboutTab({ activeTab }: AboutTabProps) {
  const [upd, setUpd] = useState<any>(null);
  const [checking, setChecking] = useState(false);
  const check = async () => { setChecking(true); try { setUpd(await CheckForUpdates(true)); } catch (e:any) { setUpd({ error: String(e?.message ?? e) }); } finally { setChecking(false); } };
  return (
    <>
      {activeTab === 'about' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <div className="flex items-center gap-4">
              <img src="/logo.svg" alt="" className="h-16 w-16 rounded-xl ring-1 ring-emerald-500/30 shadow-xs shadow-emerald-950/40" />
              <div>
                <h2 className="text-xl font-bold tracking-[0.14em] text-emerald-400">CODEXA SCANNER</h2>
                <p className="text-sm text-slate-400">Authorized Network & Web Security Assessment</p>
                <p className="text-xs text-slate-500 mt-1">Version 1.6.0</p>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <button type="button" onClick={check} disabled={checking} className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50">{checking ? 'Checking…' : 'Check for updates / အသစ်ရှိမရှိ စစ်ပါ'}</button>
                  {upd?.error && <span className="text-xs text-rose-300">{upd.error}</span>}
                  {upd && !upd.error && (upd.updateAvailable
                    ? <button type="button" onClick={() => BrowserOpenURL(upd.url)} className="text-xs font-semibold text-emerald-300 underline">v{upd.latest} available — download</button>
                    : <span className="text-xs text-slate-400">Up to date (v{upd.current}) / နောက်ဆုံးဗားရှင်းပါ</span>)}
                </div>
              </div>
            </div>
            <hr className="border-slate-800" />
            <p className="text-sm text-slate-300">
              Codexa Scanner is a desktop application for authorized network reconnaissance and HTTP security-header inspection.
              Built with Go, Wails v2, React, and TypeScript. Designed for defensive security work, education, and authorized testing only.
            </p>
            <p className="text-xs text-slate-500">
              Developed by <a href="https://arkaryan.net/" target="_blank" rel="noopener noreferrer" className="text-emerald-400 hover:text-emerald-300 underline">H!D3-C4rD</a>
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold text-emerald-300">Core Modules</h3>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {[
                ['Port Scanner', 'Concurrent TCP port checks with capped workers, live progress, cancellation, and deterministic target resolution. Active protocol fingerprinting (SSH, SMTP, TLS, HTTP, Redis) with version extraction.'],
                ['CIDR /24 Sweep', 'Bounded subnet live-host/port sweep with scope confirmation, reverse DNS, pause/resume, RPS/jitter rate limiting, JSON export, and history persistence.'],
                ['Web Audit', 'Bulk HTTP/HTTPS checks with redirect-chain disclosure, headers/cookies/TLS/CSP diagnostics, security.txt/robots.txt inspectors, client-side exposure audit (secrets, source maps, endpoints, DOM sinks, reflected params), GraphQL/OpenAPI introspection, cloud storage bucket exposure, rate-limit/cache-control audit, webhook/OAuth posture, attack surface mapper (forms, params, scripts, storage).'],
                ['Subdomain Discovery', 'Certificate Transparency enumeration with optional DNS wordlist. 15+ cloud provider takeover clues (GitHub Pages, Vercel, Netlify, AWS, Azure, Firebase, etc.) with CNAME resolution status and remediation guidance.'],
                ['Path Fuzzer', 'HEAD-only bounded path checks with framework/env/API presets, request delay, RPS/jitter rate limiting, status/Content-Length baseline comparison.'],
                ['TLS Inspector', 'Certificate trust/expiry/SANs, negotiated protocol/cipher, HTTP/2 ALPN, HTTP/3 Alt-Svc, TLS 1.2 legacy cipher probes. TLS 1.0/1.1 reports Supported/Not supported/Inconclusive.'],
                ['DNS/Email Intelligence', 'A, AAAA, MX, NS, TXT, SPF, DMARC, PTR records. RDAP registration metadata. Email policy parser: DKIM (12 selectors), SPF, DMARC, overall rating (strong/moderate/weak/missing).'],
                ['IP Information', 'Source-labeled public/private/special-use classification, reverse DNS, public-IP RDAP metadata. No geolocation.'],
                ['History & Reports', 'SQLite history (2,000 records), latest-two port diff, cross-target/scan-type selection, engagement JSON/PDF reports, bounded redaction, search/filter/delete/clear. Workspaces for multi-client isolation. Analyst finding tags (Verified/False Positive/Needs Review/Accepted Risk) and notes.'],
              ].map(([title, desc]) => (
                <div key={title} className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                  <h4 className="font-semibold text-slate-100">{title}</h4>
                  <p className="mt-1 text-xs text-slate-400">{desc}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold text-emerald-300">CLI & Automation</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <h4 className="font-semibold text-slate-100">Headless Web Audit CLI</h4>
                <p className="mt-1 text-xs text-slate-400"><code>audit --url https://example.com --fail-on high --json report.json --sarif report.sarif</code></p>
                <p className="mt-1 text-xs text-slate-400">Reuses target validation and bounded checks. Redacted JSON/SARIF 2.1.0. CI exit codes (0/1/2). <code>--allow-private</code> for lab targets.</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <h4 className="font-semibold text-slate-100">Custom Request Headers & Proxy</h4>
                <p className="mt-1 text-xs text-slate-400">Authorization, Cookie, X-API-Key with automatic redaction. HTTP/SOCKS5 proxy routing (http/https/socks5/socks5h).</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <h4 className="font-semibold text-slate-100">Extensible Rule Packs</h4>
                <p className="mt-1 text-xs text-slate-400"><code>--rules rules.yaml</code> for custom secret patterns, header rules, path wordlists. YAML/JSON supported.</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <h4 className="font-semibold text-slate-100">External Tool Import</h4>
                <p className="mt-1 text-xs text-slate-400">Nmap XML (<code>-oX</code>) and newline-delimited subdomain lists (subfinder, amass) with workspace targeting.</p>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
            <h3 className="text-sm font-bold text-emerald-300">Key Features</h3>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {[
                'Strict scope controls: per-scan target validation, redirect-chain pinning, cross-host blocking, private-target opt-in',
                'Global rate limiting: RPS caps (0-50), random jitter (0-5000ms), pause/resume for Web Audit, Path Fuzzer, CIDR sweep',
                'Command palette (Ctrl/Cmd+K): fast navigation across modules, workspaces, reports, and actions',
                'Bilingual remediation guide (EN/မြန်မာ): mechanism, common mistakes, attack scenarios, file/location, before/after diffs, deploy/verify across 6 stacks',
                'Workspace persistence: SQLite workspaces table with foreign keys, CRUD operations, history assignment, workspace-scoped views',
                'Analyst triage: finding tags (Verified/False Positive/Needs Review/Accepted Risk) and notes persisted in SQLite',
                'HTTP Inspector & Replay: raw request/response, TLS details, bounded replay (GET/HEAD/OPTIONS with modified headers within scope)',
                'Shared versioned report model with bounded redaction for credentials, URL query/fragments, sensitive result keys',
                'Cross-platform desktop: Wails v2 (Go + React + TypeScript), Linux .deb, Windows .exe, macOS .dmg (unsigned)',
              ].map((feature, i) => (
                <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                  <p className="text-xs text-slate-300">{feature}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-rose-900/60 bg-rose-950/30 p-4 space-y-2">
            <h3 className="text-sm font-bold text-rose-300">⚠ Authorized Use Only</h3>
            <p className="text-xs text-slate-400">
              Use only against systems you own or have explicit written permission to assess. Port scanning and HTTP requests may be logged, trigger defensive controls, or violate policy or law when performed without authorization. All checks are passive and non-exploitative; results are indicators for review, not proof of exploitability or a substitute for a professional assessment.
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-2 text-xs text-slate-500">
            <p>Built with: Go 1.22+, Wails v2, React 18, TypeScript, Vite, Tailwind CSS</p>
            <p>Licensed for authorized testing, education, and defensive security work.</p>
            <p>Repository: <a href="https://github.com/hidecard/codexa-scanner" target="_blank" rel="noopener noreferrer" className="text-emerald-400 hover:text-emerald-300 underline">github.com/hidecard/codexa-scanner</a></p>
          </div>
        </div>
      )}

    </>
  );
}
