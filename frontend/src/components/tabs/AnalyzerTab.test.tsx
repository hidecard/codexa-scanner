import React, { useState } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { AnalyzerTab } from './AnalyzerTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  ExportJSON: vi.fn(), ExportText: vi.fn(), ExportPDF: vi.fn(),
}));

const richResult = {
  url: 'https://example.com/login?token=secret',
  finalUrl: 'https://example.com/home',
  statusCode: 200,
  assessment: 'Passive header audit',
  grade: 'C',
  riskScore: 55,
  title: 'Example Login',
  server: 'nginx/1.25',
  poweredBy: 'PHP/8.2',
  redirects: [
    { from: 'http://example.com/login', to: 'https://example.com/login', statusCode: 301 },
    { from: 'https://example.com/login', to: 'https://example.com/home', statusCode: 0 },
  ],
  technologies: ['nginx', 'PHP'],
  edgeServices: ['Cloudflare'],
  wafDetections: [
    { name: 'Cloudflare', category: 'cdn', confidence: 'high', headers: ['cf-ray'], cookies: ['__cf_bm'], bodyMatches: ['cloudflare'], note: 'Edge detected' },
    { name: 'ModSecurity', category: 'waf', confidence: 'medium', headers: [], cookies: [], bodyMatches: [], note: '' },
    { name: 'Generic', category: 'waf', confidence: 'low' },
  ],
  tls: {
    version: 'TLS 1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384', verified: true,
    verificationSummary: '', subject: 'CN=example.com', issuer: 'CN=Example CA',
    notBefore: '2026-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z',
    daysRemaining: 200, sanCount: 2, chainSubjects: ['CN=example.com', 'CN=Example CA'],
  },
  present: { 'Strict-Transport-Security': 'max-age=31536000' },
  missing: ['Content-Security-Policy', 'X-Frame-Options'],
  findings: [
    { id: 'csp-missing', title: 'CSP missing', severity: 'medium', description: 'No CSP header', evidence: 'header absent', recommendation: 'Add a CSP' },
    { id: 'tls-weak', title: 'TLS certificate issue', severity: 'high', description: 'Weak TLS', recommendation: 'Renew certificate' },
    { id: 'dns-spf-missing', title: 'SPF DNS record missing', severity: 'low', description: 'No SPF', recommendation: 'Publish SPF' },
  ],
  securityTxt: { url: 'https://example.com/.well-known/security.txt', found: true, statusCode: 200, body: 'Contact: mailto:security@example.com', note: 'Parsed contact' },
  robotsTxt: { url: 'https://example.com/robots.txt', found: false, statusCode: 404, note: '', error: '' },
  clientSideAudit: {
    scriptsScanned: 3, scriptsFetched: 4, truncated: true,
    notes: ['One script skipped'],
    reflectedParamProbe: { kind: 'not-reflected', statusCode: 200, note: 'Marker absent', context: 'query' },
    secretFindings: [{ kind: 'api-key', value: 'sk-***redacted', scriptUrl: 'https://example.com/app.js', note: 'Pattern match' }],
    sourceMapClues: [
      { value: 'app.js.map', scriptUrl: 'https://example.com/app.js', reachable: true, statusCode: 200, note: 'Public map' },
      { value: 'vendor.js.map', reachable: false, statusCode: 403 },
      { value: 'legacy.js.map', reachable: null },
    ],
    endpointClues: Array.from({ length: 31 }, (_, i) => ({ kind: 'api', value: `/api/v1/items/${i}`, note: 'fetch call' })),
    domSinks: Array.from({ length: 21 }, (_, i) => ({ value: `innerHTML sink ${i}`, scriptUrl: 'https://example.com/app.js', line: i + 1, context: 'assignment' })),
  },
};

const errorResult = {
  url: 'https://down.example.com', error: 'connection refused', grade: 'F', riskScore: 100,
  findings: [{ id: 'unreachable', title: 'Host unreachable', severity: 'info', description: 'No response', recommendation: 'Check DNS' }],
};

const cleanResult = {
  url: 'https://clean.example.com', statusCode: 204, grade: 'A', riskScore: 0,
  title: '', server: '', present: {}, missing: [], findings: [],
  securityTxt: { url: 'https://clean.example.com/.well-known/security.txt', found: false, statusCode: 0, error: 'timeout fetching' },
  clientSideAudit: { scriptsScanned: 0, scriptsFetched: 0, truncated: false },
};

function makeProps(overrides: Record<string, unknown> = {}) {
  return {
    activeTab: 'analyzer',
    allowPrivateHTTPTargets: false,
    buildWebAuditHTML: vi.fn(() => '<html>report</html>'),
    buildWebAuditMarkdown: vi.fn(() => '# report'),
    bulkUrls: 'https://example.com',
    copiedVerificationCommand: '',
    customHeaders: '',
    excludeFileName: '',
    getGradeColor: vi.fn(() => 'grade-class'),
    getSeverityColor: vi.fn(() => 'severity-class'),
    handleBulkAnalyze: vi.fn(),
    httpDelayMs: 0, httpError: '', httpJitterMs: 0,
    httpResults: [], httpRps: 0, httpThreads: 10,
    isAnalyzing: false, isPaused: false,
    loadRuleFile: vi.fn(),
    openFindingGuide: vi.fn(),
    proxyURL: '', requestTimeout: 10, requestUserAgent: '',
    scopeFileName: '',
    setAllowPrivateHTTPTargets: vi.fn(), setBulkUrls: vi.fn(),
    setCopiedVerificationCommand: vi.fn(), setCustomHeaders: vi.fn(),
    setExcludeFileName: vi.fn(), setExcludeFileText: vi.fn(),
    setHttpDelayMs: vi.fn(), setHttpJitterMs: vi.fn(), setHttpRps: vi.fn(),
    setHttpThreads: vi.fn(), setProxyURL: vi.fn(), setRequestTimeout: vi.fn(),
    setRequestUserAgent: vi.fn(), setScopeFileName: vi.fn(), setScopeFileText: vi.fn(),
    togglePause: vi.fn(),
    ...overrides,
  } as any;
}

beforeEach(() => vi.clearAllMocks());

describe('AnalyzerTab form controls', () => {
  it('wires every option control to its setter', () => {
    const props = makeProps({ scopeFileName: 'scope.txt', excludeFileName: 'exclude.txt' });
    const { container } = render(<AnalyzerTab {...props} />);

    const numbers = container.querySelectorAll('input[type="number"]');
    fireEvent.change(numbers[0], { target: { value: '4' } });
    fireEvent.change(numbers[1], { target: { value: '250' } });
    fireEvent.change(numbers[2], { target: { value: '5' } });
    fireEvent.change(numbers[3], { target: { value: '150' } });
    expect(props.setHttpThreads).toHaveBeenCalledWith(4);
    expect(props.setHttpDelayMs).toHaveBeenCalledWith(250);
    expect(props.setHttpRps).toHaveBeenCalledWith(5);
    expect(props.setHttpJitterMs).toHaveBeenCalledWith(150);

    const selects = container.querySelectorAll('select');
    fireEvent.change(selects[0], { target: { value: 'curl/8.7.1' } });
    fireEvent.change(selects[1], { target: { value: '20' } });
    expect(props.setRequestUserAgent).toHaveBeenCalledWith('curl/8.7.1');
    expect(props.setRequestTimeout).toHaveBeenCalledWith(20);

    fireEvent.change(screen.getByPlaceholderText(/Authorization: Bearer/), { target: { value: 'X-Test: 1' } });
    expect(props.setCustomHeaders).toHaveBeenCalledWith('X-Test: 1');
    fireEvent.change(screen.getByPlaceholderText(/127\.0\.0\.1:8080/), { target: { value: 'socks5://127.0.0.1:1080' } });
    expect(props.setProxyURL).toHaveBeenCalledWith('socks5://127.0.0.1:1080');

    // Editing targets revokes the private/lab opt-in.
    fireEvent.change(screen.getByDisplayValue('https://example.com'), { target: { value: 'https://other.example.com' } });
    expect(props.setBulkUrls).toHaveBeenCalledWith('https://other.example.com');
    expect(props.setAllowPrivateHTTPTargets).toHaveBeenCalledWith(false);

    const files = container.querySelectorAll('input[type="file"]');
    const scopeFile = new File(['example.com'], 'scope.txt', { type: 'text/plain' });
    const excludeFile = new File(['bad.example.com'], 'exclude.txt', { type: 'text/plain' });
    fireEvent.change(files[0], { target: { files: [scopeFile] } });
    fireEvent.change(files[1], { target: { files: [excludeFile] } });
    expect(props.loadRuleFile).toHaveBeenCalledWith(scopeFile, props.setScopeFileText, props.setScopeFileName);
    expect(props.loadRuleFile).toHaveBeenCalledWith(excludeFile, props.setExcludeFileText, props.setExcludeFileName);
    expect(screen.getByText('scope.txt')).toBeInTheDocument();
    expect(screen.getByText('exclude.txt')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox'));
    expect(props.setAllowPrivateHTTPTargets).toHaveBeenCalledWith(true);

    fireEvent.click(screen.getByRole('button', { name: /pause scans/i }));
    expect(props.togglePause).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /analyze all targets/i }));
    expect(props.handleBulkAnalyze).toHaveBeenCalled();
    // No results yet -> no export buttons.
    expect(screen.queryByRole('button', { name: /export json/i })).not.toBeInTheDocument();
  });

  it('shows analyzing/paused/error states and disables inputs while running', () => {
    const props = makeProps({ isAnalyzing: true, isPaused: true, httpError: 'scope file rejected' });
    render(<AnalyzerTab {...props} />);
    expect(screen.getByRole('alert')).toHaveTextContent('scope file rejected');
    expect(screen.getByRole('button', { name: /analyzing targets/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /resume scans/i })).toBeInTheDocument();
    expect(screen.getByRole('checkbox')).toBeDisabled();
  });

  it('renders nothing when another tab is active', () => {
    render(<AnalyzerTab {...makeProps({ activeTab: 'dashboard' })} />);
    expect(screen.queryByRole('button', { name: /analyze all targets/i })).not.toBeInTheDocument();
  });
});

describe('AnalyzerTab results', () => {
  it('renders a rich result card with findings, WAF, TLS, inspectors and client-side clues', () => {
    const props = makeProps({ httpResults: [richResult] });
    render(<AnalyzerTab {...props} />);

    expect(screen.getByText('HTTP 200')).toBeInTheDocument();
    expect(screen.getByText(/Grade C · Risk 55\/100/)).toBeInTheDocument();
    expect(screen.getByText('Example Login')).toBeInTheDocument();
    expect(screen.getByText('nginx/1.25')).toBeInTheDocument();
    expect(screen.getByText('PHP/8.2')).toBeInTheDocument();
    expect(screen.getByText(/Redirect chain \(2 hops\)/)).toBeInTheDocument();
    expect(screen.getByText('Edge/WAF clue: Cloudflare')).toBeInTheDocument();
    expect(screen.getByText(/WAF \/ CDN Detection \(3\)/)).toBeInTheDocument();
    expect(screen.getByText(/Headers: cf-ray/)).toBeInTheDocument();
    expect(screen.getByText(/Cookies: __cf_bm/)).toBeInTheDocument();
    expect(screen.getByText(/Body matches: cloudflare/)).toBeInTheDocument();
    expect(screen.getByText(/TLS 1\.3 · TLS_AES_256_GCM_SHA384 · Certificate verified/)).toBeInTheDocument();
    expect(screen.getByText(/Verified by system trust store/)).toBeInTheDocument();
    expect(screen.getByText(/200 days remaining/)).toBeInTheDocument();
    expect(screen.getByText('Strict-Transport-Security')).toBeInTheDocument();
    expect(screen.getAllByText(/Missing: Content-Security-Policy/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Passive findings \(3 of 3\)/)).toBeInTheDocument();
    expect(screen.getByText(/Evidence: header absent/)).toBeInTheDocument();

    // Resource inspectors: found security.txt, missing robots.txt.
    expect(screen.getByText(/security\.txt: found \(HTTP 200\)/)).toBeInTheDocument();
    expect(screen.getByText(/Contact: mailto:security@example\.com/)).toBeInTheDocument();
    expect(screen.getByText(/robots\.txt: not found \(HTTP 404\)/)).toBeInTheDocument();
    expect(screen.getByText(/No readable resource returned/)).toBeInTheDocument();

    // Client-side audit sections incl. overflow counters.
    expect(screen.getByText(/3\/4 scripts scanned · capped/)).toBeInTheDocument();
    expect(screen.getByText('One script skipped')).toBeInTheDocument();
    expect(screen.getByText(/Result: not-reflected \(HTTP 200\)/)).toBeInTheDocument();
    expect(screen.getByText(/sk-\*\*\*redacted/)).toBeInTheDocument();
    expect(screen.getByText(/Reachable: yes \(HTTP 200\)/)).toBeInTheDocument();
    expect(screen.getByText(/Reachable: no\/not confirmed \(HTTP 403\)/)).toBeInTheDocument();
    expect(screen.getByText(/Reachable: n\/a/)).toBeInTheDocument();
    expect(screen.getAllByText('+1 more in JSON/export')).toHaveLength(2);
    expect(screen.getByText(/innerHTML sink 0/)).toBeInTheDocument();

    // Finding guide buttons pass finding id + result.
    fireEvent.click(screen.getAllByRole('button', { name: /why & how to fix/i })[0]);
    expect(props.openFindingGuide).toHaveBeenCalledWith('csp-missing', richResult);
  });

  it('exports results in all four formats', () => {
    const props = makeProps({ httpResults: [richResult] });
    render(<AnalyzerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /export json/i }));
    expect(Api.ExportJSON).toHaveBeenCalledWith('http_security_audit.json', JSON.stringify([richResult]));
    fireEvent.click(screen.getByRole('button', { name: /export html/i }));
    expect(props.buildWebAuditHTML).toHaveBeenCalledWith([richResult]);
    expect(Api.ExportText).toHaveBeenCalledWith('http_security_audit.html', '<html>report</html>', 'HTML Files (*.html)', '*.html');
    fireEvent.click(screen.getByRole('button', { name: /export markdown/i }));
    expect(Api.ExportText).toHaveBeenCalledWith('http_security_audit.md', '# report', 'Markdown Files (*.md)', '*.md');
    fireEvent.click(screen.getByRole('button', { name: /export pdf/i }));
    expect(Api.ExportPDF).toHaveBeenCalledWith('http_security_audit.pdf', JSON.stringify([richResult]));
  });

  it('copies a verification command and reports clipboard failure', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const props = makeProps({ httpResults: [richResult] });
    render(<AnalyzerTab {...props} />);

    // Headers + TLS + DNS commands are derived from the findings; credentials/query stripped.
    expect(screen.getByText(/curl -sS -I/)).toHaveTextContent("https://example.com/home");
    expect(screen.getByText(/openssl s_client/)).toBeInTheDocument();
    expect(screen.getByText(/dig 'example\.com' A/)).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: /^copy$/i })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    await waitFor(() => expect(props.setCopiedVerificationCommand).toHaveBeenCalledWith(expect.stringContaining('curl -sS -I')));

    writeText.mockRejectedValueOnce(new Error('denied'));
    fireEvent.click(screen.getAllByRole('button', { name: /^copy$/i })[1]);
    await waitFor(() => expect(props.setCopiedVerificationCommand).toHaveBeenCalledWith(''));
  });

  it('marks the copied command button as Copied', () => {
    const props = makeProps({ httpResults: [cleanResult], copiedVerificationCommand: '' });
    const { rerender } = render(<AnalyzerTab {...props} />);
    expect(screen.getByText(/No issues found by these passive checks/)).toBeInTheDocument();
    expect(screen.getByText('N/A')).toBeInTheDocument();
    expect(screen.getByText('Hidden')).toBeInTheDocument();
    expect(screen.getByText(/security\.txt: error/)).toBeInTheDocument();
    expect(screen.getByText('timeout fetching')).toBeInTheDocument();
    expect(screen.getByText(/No client-side clue patterns matched/)).toBeInTheDocument();
    rerender(<AnalyzerTab {...makeProps({ httpResults: [richResult], copiedVerificationCommand: "curl -sS -I --max-time 10 -- 'https://example.com/home'" })} />);
    expect(screen.getByRole('button', { name: /^copied$/i })).toBeInTheDocument();
  });

  it('renders error results with their findings and no grade badge', () => {
    render(<AnalyzerTab {...makeProps({ httpResults: [errorResult] })} />);
    expect(screen.getByText('connection refused')).toBeInTheDocument();
    expect(screen.getByText('Host unreachable')).toBeInTheDocument();
    expect(screen.getByText(/Fix: Check DNS/)).toBeInTheDocument();
    expect(screen.queryByText(/Grade F/)).not.toBeInTheDocument();
  });
});

describe('AnalyzerTab audit profiles', () => {
  it('applies Quick/Full/Stealth to concurrency, delay, RPS, jitter and timeout', () => {
    const props = makeProps();
    render(<AnalyzerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /quick/i }));
    expect(props.setHttpThreads).toHaveBeenCalledWith(10);
    expect(props.setHttpDelayMs).toHaveBeenCalledWith(0);
    expect(props.setHttpRps).toHaveBeenCalledWith(20);
    expect(props.setHttpJitterMs).toHaveBeenCalledWith(0);
    expect(props.setRequestTimeout).toHaveBeenCalledWith(5);

    fireEvent.click(screen.getByRole('button', { name: /full ·/i }));
    expect(props.setHttpThreads).toHaveBeenCalledWith(5);
    expect(props.setHttpDelayMs).toHaveBeenCalledWith(100);
    expect(props.setHttpRps).toHaveBeenCalledWith(10);
    expect(props.setHttpJitterMs).toHaveBeenCalledWith(100);
    expect(props.setRequestTimeout).toHaveBeenCalledWith(30);

    fireEvent.click(screen.getByRole('button', { name: /stealth/i }));
    expect(props.setHttpThreads).toHaveBeenCalledWith(1);
    expect(props.setHttpDelayMs).toHaveBeenCalledWith(1000);
    expect(props.setHttpRps).toHaveBeenCalledWith(1);
    expect(props.setHttpJitterMs).toHaveBeenCalledWith(500);
    expect(props.setRequestTimeout).toHaveBeenCalledWith(20);
  });

  it('shows Custom for the default values with an applied-values summary', () => {
    const { container } = render(<AnalyzerTab {...makeProps()} />);
    expect(container.querySelector('[data-profile-custom="active"]')).not.toBeNull();
    expect(
      screen.getByText(/Custom · စိတ်ကြိုက်: concurrency 10, delay 0 ms, RPS unlimited, jitter 0 ms, timeout 10 s/),
    ).toBeInTheDocument();
  });

  it('marks the matching preset pressed, then editing an option switches to Custom', () => {
    function Harness() {
      const [httpThreads, setHttpThreads] = useState(10);
      const [httpDelayMs, setHttpDelayMs] = useState(0);
      const [httpRps, setHttpRps] = useState(0);
      const [httpJitterMs, setHttpJitterMs] = useState(0);
      const [requestTimeout, setRequestTimeout] = useState(10);
      return (
        <AnalyzerTab
          {...makeProps({
            httpThreads, setHttpThreads, httpDelayMs, setHttpDelayMs,
            httpRps, setHttpRps, httpJitterMs, setHttpJitterMs,
            requestTimeout, setRequestTimeout,
          })}
        />
      );
    }
    const { container } = render(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: /stealth/i }));
    expect(screen.getByRole('button', { name: /stealth/i })).toHaveAttribute('aria-pressed', 'true');
    expect(container.querySelector('[data-profile-custom="inactive"]')).not.toBeNull();
    expect(screen.getByText(/Gentle: concurrency 1, 1000 ms delay, 500 ms jitter, RPS cap 1, 20 s timeout/)).toBeInTheDocument();
    // Applied values are visible in the editable fields.
    const numbers = container.querySelectorAll('input[type="number"]');
    expect(numbers[0]).toHaveValue(1);
    expect(numbers[1]).toHaveValue(1000);
    expect(numbers[2]).toHaveValue(1);
    expect(numbers[3]).toHaveValue(500);
    expect(container.querySelectorAll('select')[1]).toHaveValue('20');

    // Editing concurrency switches to Custom but keeps the other values.
    fireEvent.change(numbers[0], { target: { value: '3' } });
    expect(screen.getByRole('button', { name: /stealth/i })).toHaveAttribute('aria-pressed', 'false');
    expect(container.querySelector('[data-profile-custom="active"]')).not.toBeNull();
    expect(numbers[1]).toHaveValue(1000);
    expect(container.querySelectorAll('select')[1]).toHaveValue('20');
  });

  it('disables profile buttons while analyzing', () => {
    render(<AnalyzerTab {...makeProps({ isAnalyzing: true })} />);
    expect(screen.getByRole('button', { name: /quick/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /full ·/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /stealth/i })).toBeDisabled();
  });
});
