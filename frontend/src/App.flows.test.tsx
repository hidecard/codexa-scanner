import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within, act } from '@testing-library/react';
import * as Api from '../wailsjs/go/main/App';
import * as Runtime from '../wailsjs/runtime/runtime';
import App from './App';

vi.mock('../wailsjs/go/main/App', () => ({
  StartPortScan: vi.fn(), StopPortScan: vi.fn(), StartCIDRSweep: vi.fn(),
  AnalyzeBulkURLs: vi.fn(), ExportJSON: vi.fn(), ExportPortsCSV: vi.fn(),
  ExportText: vi.fn(), ExportPDF: vi.fn(), EnumerateSubdomains: vi.fn(),
  FuzzPaths: vi.fn(), InspectTLS: vi.fn(), IPInformation: vi.fn(),
  DNSIntelligence: vi.fn(), SearchScanHistory: vi.fn(),
  DiffLatestPortScans: vi.fn(), DiffHistoryEntries: vi.fn(),
  DiffLatestWebAuditScans: vi.fn(), DeleteScanHistoryEntry: vi.fn(),
  ClearScanHistory: vi.fn(), GetRemediationKnowledge: vi.fn(),
  PauseScans: vi.fn(), ResumeScans: vi.fn(), IsScansPaused: vi.fn(),
  CreateWorkspace: vi.fn(), ListWorkspaces: vi.fn(), DeleteWorkspace: vi.fn(),
  GetWorkspaceScans: vi.fn(), UpdateHistoryWorkspace: vi.fn(),
  GetFindingTags: vi.fn(), GetFindingNotes: vi.fn(), SetFindingTag: vi.fn(),
  SetFindingNote: vi.fn(), DeleteFindingTag: vi.fn(), DeleteFindingNote: vi.fn(),
  ImportNmapXML: vi.fn(), ImportNmapXMLFile: vi.fn(), ImportNmapXMLToWorkspace: vi.fn(),
  ImportSubdomains: vi.fn(), ImportSubdomainsFile: vi.fn(), ImportSubdomainsToWorkspace: vi.fn(),
  InspectHTTP: vi.fn(), ReplayHTTPRequest: vi.fn(), SyncLatestCVEs: vi.fn(),
  GetLatestThreatFeed: vi.fn(), SyncLiveCVEFeed: vi.fn(), GetCachedCVEFeed: vi.fn(),
  GetHistoryDBPath: vi.fn(), IsHistoryDBReady: vi.fn(),
  CreateScheduledScan: vi.fn(), ListScheduledScans: vi.fn(), DeleteScheduledScan: vi.fn(),
  RunScheduledScan: vi.fn(), UpdateScheduledScan: vi.fn(), SetScheduleAlertMode: vi.fn(),
  GetAlertSettings: vi.fn(), SaveAlertSettings: vi.fn(),
  SendTelegramTest: vi.fn(), SendDiscordTest: vi.fn(),
}));

vi.mock('../wailsjs/runtime/runtime', () => ({
  EventsOn: vi.fn(), EventsOff: vi.fn(), BrowserOpenURL: vi.fn(),
}));

type Handler = (...args: any[]) => void;
let handlers: Record<string, Handler> = {};
const emit = (name: string, ...args: any[]) => act(() => { handlers[name]?.(...args); });

const kb = {
  stacks: ['Next.js', 'Laravel', 'Express', 'Nginx', 'Apache', 'Supabase'],
  entries: [
    {
      id: 'csp-missing', title: { en: 'Missing CSP', my: 'CSP မရှိပါ' },
      severity: 'medium', priority: 'P1', changeRisk: 'low',
      mechanism: { en: 'No CSP header', my: '' }, rootCause: { en: 'Not configured' },
      impact: { en: 'XSS impact' }, prerequisites: { en: ['backup'] },
      implementationNotes: { en: ['test first'] }, commonMistakes: { en: ['unsafe-inline'] },
      attackScenario: { en: 'Injected script' }, attackSteps: { en: ['find sink'] },
      falsePositiveNotes: { en: 'meta CSP' }, whereToFix: { en: 'server config' },
      verificationSteps: { en: ['curl -I'] }, relatedFindings: [], references: [],
      stacks: { Laravel: { file: 'app/Http/Middleware', location: 'handle()', before: '// none', after: 'header(...)', deploy: 'deploy', verify: 'curl', rollback: 'revert' } },
    },
    { id: 'cookie-secure-missing', title: { en: 'Cookie Secure missing' }, mechanism: { en: 'cookie over http' } },
    { id: 'generic-finding', title: { en: 'Generic finding' }, mechanism: { en: 'generic mechanism' } },
  ],
};

beforeEach(() => {
  vi.clearAllMocks();
  handlers = {};
  (Runtime.EventsOn as any).mockImplementation((name: string, cb: Handler) => { handlers[name] = cb; });
  (Api.SearchScanHistory as any).mockResolvedValue([]);
  (Api.ListWorkspaces as any).mockResolvedValue([]);
  (Api.GetFindingTags as any).mockResolvedValue([]);
  (Api.GetFindingNotes as any).mockResolvedValue([]);
  (Api.DiffLatestPortScans as any).mockResolvedValue({ target: '', newPorts: [], removedPorts: [] });
  (Api.DiffLatestWebAuditScans as any).mockResolvedValue({ target: '', urlDiffs: [] });
  (Api.GetRemediationKnowledge as any).mockResolvedValue(kb);
  (Api.GetLatestThreatFeed as any).mockResolvedValue([]);
  (Api.ListScheduledScans as any).mockResolvedValue([]);
  (Api.GetAlertSettings as any).mockResolvedValue({ telegramConfigured: false, telegramChatId: '', discordConfigured: false });
});

function openTab(group: RegExp, label: string) {
  fireEvent.click(screen.getByRole('button', { name: group }));
  const nav = screen.getByRole('navigation', { name: /scanner modules/i });
  fireEvent.click(within(nav).getByText(label, { exact: true }));
}

const entry = (id: number, scanType: string, target: string, result: unknown) => ({
  id, scanType, target, result: JSON.stringify(result), createdAt: '2026-12-17T00:00:00Z',
}) as any;

describe('App port scan flow', () => {
  it('starts, streams findings sorted, stops, and handles cancel/failure events', async () => {
    (Api.StartPortScan as any).mockResolvedValue('STARTED');
    (Api.StopPortScan as any).mockResolvedValue(undefined);
    render(<App />);
    openTab(/assessment/i, 'Ports');
    fireEvent.click(screen.getAllByRole('checkbox')[0]);
    fireEvent.click(screen.getByRole('button', { name: /start live scan/i }));
    await waitFor(() => expect(Api.StartPortScan).toHaveBeenCalledWith('scanme.nmap.org', 1, 1024, 200, 800, true));
    // Scope confirmation is consumed by starting.
    expect(screen.getAllByRole('checkbox')[0]).not.toBeChecked();

    emit('scan:target', '45.33.32.156');
    emit('port:found', { port: 443, service: 'https', banner: 'nginx' });
    emit('port:found', { port: 22, service: 'ssh', banner: 'OpenSSH' });
    emit('scan:progress', 55);
    expect(screen.getByText(/Pinned scan address:/)).toHaveTextContent('45.33.32.156');
    expect(screen.getByText('2 Open Ports Found')).toBeInTheDocument();
    const rows = screen.getAllByText(/\/tcp$/).map((el) => el.textContent);
    expect(rows).toEqual(['22/tcp', '443/tcp']);

    fireEvent.click(screen.getByRole('button', { name: /stop scan \(55%\)/i }));
    await waitFor(() => expect(Api.StopPortScan).toHaveBeenCalled());
    emit('scan:done', 'cancelled');
    expect(await screen.findByText('Scan cancelled.')).toBeInTheDocument();

    // A failed completion keeps an existing error message.
    emit('scan:error', 'connection reset');
    emit('scan:done', 'failed');
    expect(screen.getByText('connection reset')).toBeInTheDocument();
    emit('scan:control', 'paused');
    emit('scan:status', 'running');
  });

  it('surfaces non-STARTED status and start/stop errors', async () => {
    (Api.StartPortScan as any).mockResolvedValue('ERROR: target not in scope');
    const { unmount } = render(<App />);
    openTab(/assessment/i, 'Ports');
    fireEvent.click(screen.getAllByRole('checkbox')[0]);
    fireEvent.click(screen.getByRole('button', { name: /start live scan/i }));
    expect(await screen.findByText('ERROR: target not in scope')).toBeInTheDocument();
    unmount();

    (Api.StartPortScan as any).mockRejectedValue(new Error('backend down'));
    render(<App />);
    openTab(/assessment/i, 'Ports');
    fireEvent.click(screen.getAllByRole('checkbox')[0]);
    fireEvent.click(screen.getByRole('button', { name: /start live scan/i }));
    expect(await screen.findByText('backend down')).toBeInTheDocument();
  });

  it('runs a CIDR sweep to completion via events and reports start errors', async () => {
    (Api.StartCIDRSweep as any).mockResolvedValue('STARTED');
    render(<App />);
    openTab(/assessment/i, 'Ports');
    fireEvent.click(screen.getAllByRole('checkbox')[1]);
    fireEvent.click(screen.getByRole('button', { name: /start cidr/i }));
    await waitFor(() => expect(Api.StartCIDRSweep).toHaveBeenCalledWith('192.168.1.0/24', 1, 1024, 10, 800, true, 0, 0));
    emit('cidr:progress', 40);
    expect(screen.getByRole('button', { name: /stop sweep \(40%\)/i })).toBeInTheDocument();
    emit('cidr:sweep-done', {
      cidr: '192.168.1.0/24', liveHosts: 1, scanned: 254,
      hosts: [{ ip: '192.168.1.10', hostname: 'router', ports: [{ port: 80, service: 'http', banner: 'nginx' }] }],
    });
    expect(await screen.findByText(/1 Live Hosts \/ 254 Scanned/)).toBeInTheDocument();
    expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
  });
});

describe('App web audit flow', () => {
  const results = [
    {
      url: 'https://example.com/<script>', finalUrl: 'https://example.com/home', statusCode: 200,
      grade: 'A', riskScore: 10, title: 'Home "quoted"', server: 'nginx', technologies: ['Laravel', 'PHP'],
      present: {}, missing: ['Content-Security-Policy'],
      findings: [
        { id: 'csp-missing', title: 'CSP missing', severity: 'critical', description: 'd', evidence: 'e', recommendation: 'r' },
        { id: 'cookie-secure-missing-session', title: 'Cookie flag', severity: 'medium', description: 'd', recommendation: 'r' },
        { id: 'mystery-thing', title: 'Mystery', severity: 'low', description: 'd', recommendation: 'r' },
        { id: 'info-thing', title: 'Info', severity: 'info', description: 'd', recommendation: 'r' },
      ],
    },
    { url: 'https://down.example.com', error: 'connection refused', grade: 'F', riskScore: 100, findings: [] },
    { url: 'https://b.example.com', statusCode: 200, grade: 'B', riskScore: 30, title: '', findings: [], missing: [] },
    { url: 'https://c.example.com', statusCode: 200, grade: 'C', riskScore: 50, title: '', findings: [], missing: [] },
  ];

  it('analyzes, renders grades, opens guides (direct/prefix/generic) and exports reports', async () => {
    (Api.AnalyzeBulkURLs as any).mockResolvedValue(results);
    render(<App />);
    openTab(/web security/i, 'Web Audit');
    fireEvent.click(screen.getByRole('button', { name: /analyze all targets/i }));
    await waitFor(() => expect(Api.AnalyzeBulkURLs).toHaveBeenCalledWith(
      expect.stringContaining('https://example.com'), 10, false, 0, 0, 0, '', 10,
      { Authorization: 'Bearer ***', Cookie: 'session=***' }, '', '', '', expect.anything()));
    expect(await screen.findByText(/Grade A · Risk 10\/100/)).toBeInTheDocument();
    expect(screen.getByText(/Grade B · Risk 30\/100/)).toBeInTheDocument();
    expect(screen.getByText(/Grade C · Risk 50\/100/)).toBeInTheDocument();
    expect(screen.getByText('connection refused')).toBeInTheDocument();

    // Direct guide match; Laravel stack detected from technologies.
    fireEvent.click(screen.getAllByRole('button', { name: /why & how to fix/i })[0]);
    expect(await screen.findByRole('heading', { name: 'Missing CSP' })).toBeInTheDocument();
    expect(screen.getByText(/Detected: Laravel/)).toBeInTheDocument();
    expect(screen.getByText(/Target file\/path:/)).toHaveTextContent('app/Http/Middleware');
    fireEvent.click(screen.getByRole('button', { name: /^close$/i }));

    // Prefix guide match for cookie findings.
    fireEvent.click(screen.getAllByRole('button', { name: /why & how to fix/i })[1]);
    expect(await screen.findByRole('heading', { name: 'Cookie Secure missing' })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Cookie Secure missing' })).not.toBeInTheDocument());

    // Generic fallback guide.
    fireEvent.click(screen.getAllByRole('button', { name: /why & how to fix/i })[2]);
    expect(await screen.findByRole('heading', { name: 'Generic finding' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^close$/i }));

    fireEvent.click(screen.getByRole('button', { name: /export html/i }));
    const html = (Api.ExportText as any).mock.calls.find((c: any[]) => c[0].endsWith('.html'))[1] as string;
    expect(html).toContain('Web Audit Summary Report');
    expect(html).toContain('&lt;script&gt;');
    expect(html).toContain('&quot;quoted&quot;');
    expect(html).toContain('connection refused');
    fireEvent.click(screen.getByRole('button', { name: /export markdown/i }));
    const md = (Api.ExportText as any).mock.calls.find((c: any[]) => c[0].endsWith('.md'))[1] as string;
    expect(md).toContain('# Web Audit Summary Report');
    expect(md).toContain('**[critical] CSP missing**');
    expect(md).toContain('- Error: connection refused');
  });

  it('shows analyze errors and toggles pause/resume', async () => {
    (Api.AnalyzeBulkURLs as any).mockRejectedValue(new Error('proxy unreachable'));
    (Api.PauseScans as any).mockResolvedValue(undefined);
    (Api.ResumeScans as any).mockResolvedValue(undefined);
    render(<App />);
    openTab(/web security/i, 'Web Audit');
    fireEvent.click(screen.getByRole('button', { name: /analyze all targets/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('proxy unreachable');

    fireEvent.click(screen.getByRole('button', { name: /pause scans/i }));
    await waitFor(() => expect(Api.PauseScans).toHaveBeenCalled());
    fireEvent.click(await screen.findByRole('button', { name: /resume scans/i }));
    await waitFor(() => expect(Api.ResumeScans).toHaveBeenCalled());
  });
});

describe('App recon flows', () => {
  it('enumerates subdomains and sends them to Web Audit', async () => {
    (Api.EnumerateSubdomains as any).mockResolvedValue({
      domain: 'example.com', names: ['www.example.com', 'api.example.com'], errors: [],
    });
    render(<App />);
    openTab(/network intelligence/i, 'Subdomains');
    fireEvent.click(screen.getByRole('button', { name: /query certificate transparency/i }));
    await waitFor(() => expect(Api.EnumerateSubdomains).toHaveBeenCalledWith('example.com', ['www', 'api', 'mail', 'dev', 'staging'], false));
    expect(await screen.findByText('api.example.com')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /send first 100 to web audit/i }));
    expect(await screen.findByDisplayValue(/https:\/\/www\.example\.com/)).toBeInTheDocument();
  });

  it('runs fuzzer, TLS, DNS and IP modules and surfaces recon errors', async () => {
    (Api.FuzzPaths as any).mockResolvedValue({
      baseUrl: 'https://example.com', error: '',
      paths: [{ url: 'https://example.com/admin', statusCode: 200, contentLength: 99 }],
    });
    (Api.InspectTLS as any).mockResolvedValue({
      host: 'example.com', port: 443, tlsVersion: 'TLS 1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384',
      trusted: true, subject: 'CN=example.com', issuer: 'CN=CA', notAfter: '2027-01-01T00:00:00Z',
      daysRemaining: 200, http2Supported: true, http3Advertised: false, sans: ['example.com'],
      tls10Status: 'supported', tls11Status: 'not_supported',
    });
    (Api.DNSIntelligence as any).mockResolvedValue({
      domain: 'example.com', a: ['93.184.216.34'], aaaa: [], mx: [], ns: [], txt: [], spf: [], dmarc: [],
      ptr: {}, rdap: [], errors: [],
    });
    (Api.IPInformation as any).mockResolvedValue({
      ip: '8.8.8.8', addressClass: 'public', reverseDns: ['dns.google'], rdap: null,
      sources: ['local classification'], errors: [],
    });
    render(<App />);

    openTab(/network intelligence/i, 'Path Fuzzer');
    fireEvent.click(screen.getByRole('button', { name: /run head-only path checks/i }));
    expect(await screen.findByText(/1 candidate paths/)).toBeInTheDocument();
    expect(Api.FuzzPaths).toHaveBeenCalledWith('https://example.com', expect.any(Array), 5, 0, 0, 0, '', 10, '');

    openTab(/network intelligence/i, 'TLS');
    fireEvent.click(screen.getByRole('button', { name: /inspect certificate/i }));
    expect(await screen.findByText(/TLS 1\.0 · Supported/)).toBeInTheDocument();
    expect(screen.getByText(/TLS 1\.1 · Not supported/)).toBeInTheDocument();

    openTab(/network intelligence/i, 'DNS');
    fireEvent.click(screen.getByRole('button', { name: /inspect dns records/i }));
    expect(await screen.findByText(/DNS intelligence · example\.com/)).toBeInTheDocument();
    expect(Api.DNSIntelligence).toHaveBeenCalledWith('example.com', false);

    openTab(/network intelligence/i, 'IP Info');
    fireEvent.click(screen.getByRole('button', { name: /inspect ip information/i }));
    expect(await screen.findByText('dns.google')).toBeInTheDocument();

    (Api.DNSIntelligence as any).mockRejectedValue(new Error('resolver offline'));
    openTab(/network intelligence/i, 'DNS');
    fireEvent.click(screen.getByRole('button', { name: /inspect dns records/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('resolver offline');
  });
});

describe('App CVE feed flow', () => {
  const summary = {
    totalCached: 12, kevCount: 3, affectedCount: 1, lastSyncedAt: '2026-12-17T10:00:00Z',
    items: [{
      cveId: 'CVE-2026-0001', isKev: true, matchedTargets: ['example.com'], severity: 'CRITICAL',
      cvssScore: 9.8, vendor: 'nginx', product: 'nginx', title: 'RCE', description: 'overflow', references: [],
    }],
  };

  it('loads cached feed, filters, syncs with warnings and surfaces errors', async () => {
    (Api.GetCachedCVEFeed as any).mockResolvedValue(summary);
    (Api.SyncLiveCVEFeed as any).mockResolvedValue({ ...summary, syncError: 'NVD throttled' });
    render(<App />);
    openTab(/assessment/i, 'CVE Feed');
    fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
    expect(await screen.findByText(/Loaded 12 CVEs from local cache/)).toBeInTheDocument();
    expect(Api.GetCachedCVEFeed).toHaveBeenCalledWith('ALL', false);
    expect(screen.getByText('CVE-2026-0001')).toBeInTheDocument();
    expect(screen.getByText(/Last synced:/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /affects my targets/i }));
    await waitFor(() => expect(Api.GetCachedCVEFeed).toHaveBeenCalledWith('ALL', false));
    fireEvent.click(screen.getByRole('button', { name: /sync now/i }));
    expect(await screen.findByText(/Sync completed with warnings: NVD throttled/)).toBeInTheDocument();
    expect(Api.SyncLiveCVEFeed).toHaveBeenCalledWith('');

    (Api.GetCachedCVEFeed as any).mockRejectedValue(new Error('cache corrupt'));
    fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
    expect(await screen.findByText('cache corrupt')).toBeInTheDocument();
    (Api.SyncLiveCVEFeed as any).mockRejectedValue(new Error('offline'));
    fireEvent.click(screen.getByRole('button', { name: /sync now/i }));
    expect(await screen.findByText('offline')).toBeInTheDocument();
  });
});

describe('App inspector and import flows', () => {
  it('inspects a URL, replays as HEAD, and shows result errors', async () => {
    (Api.InspectHTTP as any).mockResolvedValue({
      request: { method: 'GET', url: 'https://example.com/', headers: { Host: 'example.com' }, body: '' },
      response: { statusCode: 200, headers: { Server: 'nginx' }, body: 'hello', bodyTruncated: false, tls: null },
      error: '',
    });
    (Api.ReplayHTTPRequest as any).mockResolvedValue({
      request: { method: 'HEAD', url: 'https://example.com/', headers: {}, body: '' },
      response: { statusCode: 200, headers: {}, body: '', bodyTruncated: false, tls: null },
      error: 'replay warning',
    });
    render(<App />);
    openTab(/web security/i, 'Inspector');
    fireEvent.change(screen.getByPlaceholderText(/example\.com\/path/), { target: { value: 'https://example.com/' } });
    fireEvent.click(screen.getByRole('button', { name: /^inspect$/i }));
    expect(await screen.findByText(/RESPONSE HTTP\/1\.1 200/)).toBeInTheDocument();
    expect(Api.InspectHTTP).toHaveBeenCalledWith({
      url: 'https://example.com/', method: 'GET', headers: {}, allowPrivate: false, timeoutSeconds: 10,
    });
    fireEvent.click(screen.getByRole('button', { name: /replay as head/i }));
    await waitFor(() => expect(Api.ReplayHTTPRequest).toHaveBeenCalledWith(
      { url: 'https://example.com/', method: 'GET', headers: { Host: 'example.com' }, allowPrivate: false, timeoutSeconds: 10 },
      { method: 'HEAD' }));
    expect(await screen.findByText('replay warning')).toBeInTheDocument();

    (Api.InspectHTTP as any).mockRejectedValue(new Error('dns failed'));
    fireEvent.click(screen.getByRole('button', { name: /^inspect$/i }));
    expect(await screen.findByText('dns failed')).toBeInTheDocument();
  });

  it('validates empty imports, imports pasted XML/subdomains and files', async () => {
    (Api.ImportNmapXML as any).mockResolvedValue({ hostsProcessed: 2, hostsUp: 1, portsFound: 3, webEndpointsFound: 1, errors: [] });
    (Api.ImportSubdomains as any).mockResolvedValue({ subdomainsLoaded: 5, duplicatesRemoved: 1, invalidEntries: 0, errors: ['one bad line'] });
    (Api.ImportNmapXMLFile as any).mockResolvedValue({ hostsProcessed: 1, hostsUp: 1, portsFound: 1, webEndpointsFound: 0, errors: [] });
    const { container } = render(<App />);
    openTab(/settings/i, 'Import');

    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[0]);
    expect(await screen.findAllByText('Select a file or paste Nmap XML content')).not.toHaveLength(0);

    fireEvent.change(screen.getByPlaceholderText(/paste nmap xml/i), { target: { value: '<nmaprun/>' } });
    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[0]);
    await waitFor(() => expect(Api.ImportNmapXML).toHaveBeenCalledWith('<nmaprun/>'));
    expect(await screen.findByText(/Hosts processed:/)).toHaveTextContent('2');

    fireEvent.change(screen.getByPlaceholderText(/paste subdomains/i), { target: { value: 'www.example.com' } });
    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[1]);
    await waitFor(() => expect(Api.ImportSubdomains).toHaveBeenCalledWith('www.example.com'));
    expect(await screen.findByText(/Loaded:/)).toHaveTextContent('5');
    expect(screen.getAllByText(/Errors: one bad line/).length).toBeGreaterThan(0);

    const files = container.querySelectorAll('input[type="file"]');
    fireEvent.change(files[0], { target: { files: [new File(['<nmaprun/>'], 'scan.xml')] } });
    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[0]);
    await waitFor(() => expect(Api.ImportNmapXMLFile).toHaveBeenCalledWith('scan.xml'));

    (Api.ImportSubdomains as any).mockRejectedValue(new Error('import crashed'));
    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[1]);
    expect(await screen.findAllByText('import crashed')).not.toHaveLength(0);
  });
});

describe('App history, workspaces and asset tree flows', () => {
  it('exports engagement reports and runs the web audit diff from History', async () => {
    (Api.SearchScanHistory as any).mockResolvedValue([
      entry(2, 'port', 'example.com', [{ port: 443 }]),
      entry(1, 'http', 'https://example.com', []),
    ]);
    render(<App />);
    openTab(/reports & history/i, 'History');
    const boxes = await screen.findAllByLabelText(/for engagement report/i);
    fireEvent.click(boxes[0]);
    fireEvent.click(screen.getByRole('button', { name: /engagement json \(1\)/i }));
    expect(Api.ExportJSON).toHaveBeenCalledWith('engagement_report.json', expect.stringContaining('"id":2'));
    fireEvent.click(screen.getByRole('button', { name: /engagement pdf \(1\)/i }));
    expect(Api.ExportPDF).toHaveBeenCalledWith('engagement_report.pdf', expect.any(String));
    // Deselecting removes it again.
    fireEvent.click(boxes[0]);
    expect(screen.getByRole('button', { name: /engagement json \(0\)/i })).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: /compare web audit diff/i }));
    await waitFor(() => expect(Api.DiffLatestWebAuditScans).toHaveBeenCalledWith('scanme.nmap.org'));
  });

  it('assigns a history entry to the selected workspace', async () => {
    (Api.ListWorkspaces as any).mockResolvedValue([{ id: 5, name: 'Client Corp', description: '', createdAt: '2026-12-01T00:00:00Z' }]);
    (Api.SearchScanHistory as any).mockResolvedValue([entry(2, 'port', 'example.com', [{ port: 443 }])]);
    (Api.UpdateHistoryWorkspace as any).mockResolvedValue(undefined);
    render(<App />);
    openTab(/settings/i, 'Workspaces');
    expect(await screen.findByText('Client Corp')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^select$/i }));
    fireEvent.click(await screen.findByRole('button', { name: /^assign$/i }));
    await waitFor(() => expect(Api.UpdateHistoryWorkspace).toHaveBeenCalledWith(2, 5));
  });

  it('exports the asset tree as JSON/SVG/PNG downloads', async () => {
    (Api.SearchScanHistory as any).mockResolvedValue([
      entry(7, 'http', 'https://example.com', [{ url: 'https://example.com', grade: 'C', riskScore: 55, findings: [{ id: 'csp-missing', title: 'CSP missing', severity: 'medium' }] }]),
    ]);
    const createObjectURL = vi.fn(() => 'blob:mock');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true });
    const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const ctx = { fillStyle: '', fillRect: vi.fn(), drawImage: vi.fn() };
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(ctx as any);
    vi.spyOn(HTMLCanvasElement.prototype, 'toBlob').mockImplementation((cb: any) => cb(new Blob(['png'])));
    class FakeImage {
      onload: (() => void) | null = null;
      set src(_v: string) { queueMicrotask(() => this.onload?.()); }
    }
    vi.stubGlobal('Image', FakeImage);

    render(<App />);
    openTab(/reports & history/i, 'Asset Tree');
    fireEvent.click(await screen.findByRole('button', { name: /expand all/i }));
    fireEvent.click(screen.getByRole('button', { name: /export json/i }));
    fireEvent.click(screen.getByRole('button', { name: /export svg/i }));
    fireEvent.click(screen.getByRole('button', { name: /export png/i }));
    await waitFor(() => expect(anchorClick).toHaveBeenCalledTimes(3));
    expect(createObjectURL).toHaveBeenCalled();
    expect(ctx.fillRect).toHaveBeenCalled();
    expect(ctx.drawImage).toHaveBeenCalled();
    vi.unstubAllGlobals();
    anchorClick.mockRestore();
  });

  it('opens a playbook guide into the drawer', async () => {
    render(<App />);
    openTab(/reports & history/i, 'Playbook');
    expect(await screen.findByText('Missing CSP')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /csp-missing/ }));
    expect(await screen.findByRole('heading', { name: 'Missing CSP' })).toBeInTheDocument();
    expect(screen.getByText(/Open this finding from a saved history record/)).toBeInTheDocument();
  });
});

describe('App shell', () => {
  it('closes nav dropdowns on outside click and opens the developer link', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /network intelligence/i }));
    const nav = screen.getByRole('navigation', { name: /scanner modules/i });
    expect(within(nav).getByText('Subdomains', { exact: true })).toBeInTheDocument();
    fireEvent.mouseDown(document.body);
    await waitFor(() => expect(within(nav).queryByText('Subdomains', { exact: true })).not.toBeInTheDocument());
    // Toggling the same group twice closes it too.
    fireEvent.click(screen.getByRole('button', { name: /network intelligence/i }));
    fireEvent.click(screen.getByRole('button', { name: /network intelligence/i }));
    expect(within(nav).queryByText('Subdomains', { exact: true })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'H!D3-C4rD' }));
    expect(Runtime.BrowserOpenURL).toHaveBeenCalledWith('https://arkaryan.net/');
    fireEvent.click(screen.getByRole('button', { name: /^dashboard$/i }));
    expect(screen.getByText('History records')).toBeInTheDocument();
  });
});
