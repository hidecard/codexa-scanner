import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import * as Runtime from '../../../wailsjs/runtime/runtime';
import { CveFeedTab } from './CveFeedTab';
import { ImportTab } from './ImportTab';
import { InspectorTab } from './InspectorTab';
import { PlaybookTab } from './PlaybookTab';
import { AboutTab } from './AboutTab';
import { CommandPalette } from './CommandPalette';
import { FindingDrawer } from './FindingDrawer';
import { AssetTreeTab } from './AssetTreeTab';
import { parseCustomHeaders } from '../../lib/helpers';

vi.mock('../../../wailsjs/runtime/runtime', () => ({ BrowserOpenURL: vi.fn() }));

beforeEach(() => vi.clearAllMocks());

describe('CveFeedTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'cvefeed', cveFeederror: '', cveFeedFilter: 'ALL',
      cveFeedLastSynced: '', cveFeedSearch: '', cveFeedStatus: '',
      cveFeedSummary: null, isCVEFeedLoading: false, loadCVEFeed: vi.fn(),
      setCVEFeedFilter: vi.fn(), setCVEFeedSearch: vi.fn(), syncCVEFeed: vi.fn(),
      ...overrides,
    } as any;
  }

  const items = [
    {
      cveId: 'CVE-2026-0001', isKev: true, matchedTargets: ['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com'],
      severity: 'CRITICAL', cvssScore: 9.8, vendor: 'nginx', product: 'nginx',
      title: 'Remote code execution', description: 'Buffer overflow in HTTP/2',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001', 'https://nginx.org/news', 'https://example.com/advisory'],
    },
    {
      cveId: 'CVE-2026-0002', isKev: false, matchedTargets: ['shop.example.com'],
      severity: 'HIGH', cvssScore: 7.5, vendor: '', product: 'wordpress',
      title: 'Stored XSS', description: 'Plugin XSS', references: [],
    },
    {
      cveId: 'CVE-2026-0003', isKev: false, matchedTargets: [],
      severity: 'MEDIUM', cvssScore: 0, vendor: 'apache', product: 'httpd',
      title: 'Info disclosure', description: 'Version banner', references: ['https://httpd.apache.org/security'],
    },
  ];
  const summary = { totalCached: 120, kevCount: 40, affectedCount: 2, items };

  it('renders summary counts and CVE cards with KEV/affected badges', () => {
    render(<CveFeedTab {...makeProps({
      cveFeedSummary: summary, cveFeedLastSynced: '2026-12-17 10:00',
      cveFeedStatus: 'Feed up to date', cveFeedError: 'NVD rate limited',
    })} />);
    expect(screen.getByText('Total: 120')).toBeInTheDocument();
    expect(screen.getByText('CISA KEV: 40')).toBeInTheDocument();
    expect(screen.getByText('Affects Your Assets: 2')).toBeInTheDocument();
    expect(screen.getByText('CVE-2026-0001')).toBeInTheDocument();
    expect(screen.getByText('KEV Active')).toBeInTheDocument();
    expect(screen.getByText('Affects 4 Targets')).toBeInTheDocument();
    expect(screen.getByText('Affects 1 Target')).toBeInTheDocument();
    expect(screen.getByText(/CRITICAL · CVSS 9\.8/)).toBeInTheDocument();
    expect(screen.getByText('nginx / nginx')).toBeInTheDocument();
    expect(screen.getByText('wordpress')).toBeInTheDocument();
    expect(screen.getByText(/Affected: a\.example\.com, b\.example\.com, c\.example\.com \+1 more/)).toBeInTheDocument();
    expect(screen.getByText('+1 more')).toBeInTheDocument();
    expect(screen.getByText(/Last synced: 2026-12-17/)).toBeInTheDocument();
    expect(screen.getByText('Feed up to date')).toBeInTheDocument();
    expect(screen.getByText('NVD rate limited')).toBeInTheDocument();
  });

  it('opens reference links in the browser', () => {
    render(<CveFeedTab {...makeProps({ cveFeedSummary: summary })} />);
    fireEvent.click(screen.getByRole('button', { name: 'nvd.nist.gov' }));
    expect(Runtime.BrowserOpenURL).toHaveBeenCalledWith('https://nvd.nist.gov/vuln/detail/CVE-2026-0001');
  });

  it('filters cards by search text across id/product/vendor/title', () => {
    const { rerender } = render(<CveFeedTab {...makeProps({ cveFeedSummary: summary, cveFeedSearch: 'wordpress' })} />);
    expect(screen.getByText('CVE-2026-0002')).toBeInTheDocument();
    expect(screen.queryByText('CVE-2026-0001')).not.toBeInTheDocument();
    rerender(<CveFeedTab {...makeProps({ cveFeedSummary: summary, cveFeedSearch: 'apache' })} />);
    expect(screen.getByText('CVE-2026-0003')).toBeInTheDocument();
    rerender(<CveFeedTab {...makeProps({ cveFeedSummary: summary, cveFeedSearch: 'remote code' })} />);
    expect(screen.getByText('CVE-2026-0001')).toBeInTheDocument();
  });

  it('wires sync, refresh, filter buttons and search input', () => {
    const props = makeProps({ cveFeedSummary: summary });
    render(<CveFeedTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /sync now/i }));
    expect(props.syncCVEFeed).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
    expect(props.loadCVEFeed).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: /cisa exploited/i }));
    expect(props.setCVEFeedFilter).toHaveBeenCalledWith('KEV');
    fireEvent.click(screen.getByRole('button', { name: /critical only/i }));
    expect(props.setCVEFeedFilter).toHaveBeenCalledWith('CRITICAL');
    fireEvent.click(screen.getByRole('button', { name: /affects my targets/i }));
    expect(props.setCVEFeedFilter).toHaveBeenCalledWith('AFFECTED');
    fireEvent.click(screen.getByRole('button', { name: /all recent/i }));
    expect(props.setCVEFeedFilter).toHaveBeenCalledWith('ALL');
    expect(props.loadCVEFeed).toHaveBeenCalledTimes(5);
    fireEvent.change(screen.getByPlaceholderText(/search cve id/i), { target: { value: 'nginx' } });
    expect(props.setCVEFeedSearch).toHaveBeenCalledWith('nginx');
  });

  it('caps the grid at 50 entries with a hint, and shows empty/loading states', () => {
    const many = Array.from({ length: 51 }, (_, i) => ({
      cveId: `CVE-2026-${1000 + i}`, isKev: false, matchedTargets: [], severity: 'HIGH',
      cvssScore: 8, vendor: 'v', product: 'p', title: 't', description: 'd', references: [],
    }));
    const { rerender } = render(<CveFeedTab {...makeProps({ cveFeedSummary: { totalCached: 51, kevCount: 0, affectedCount: 0, items: many } })} />);
    expect(screen.getByText(/Showing 50 of 51 entries/)).toBeInTheDocument();
    expect(screen.queryByText('CVE-2026-1050')).not.toBeInTheDocument();
    rerender(<CveFeedTab {...makeProps({ isCVEFeedLoading: true })} />);
    expect(screen.getByText(/No CVE feed data/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /syncing/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^refresh$/i })).toBeDisabled();
  });
});

describe('ImportTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'import', handleImportNmap: vi.fn(), handleImportSubdomains: vi.fn(),
      importerror: '', importNmapText: '', importSubdomainsText: '',
      nmapImportResult: null, selectedWorkspaceID: null,
      setImportNmapFile: vi.fn(), setImportNmapText: vi.fn(),
      setImportSubdomainsFile: vi.fn(), setImportSubdomainsText: vi.fn(),
      subdomainImportResult: null, ...overrides,
    } as any;
  }

  it('imports nmap and subdomains to default and to the selected workspace', () => {
    const props = makeProps({ selectedWorkspaceID: 5 });
    const { container } = render(<ImportTab {...props} />);
    const files = container.querySelectorAll('input[type="file"]');
    const xml = new File(['<nmaprun/>'], 'scan.xml', { type: 'text/xml' });
    const list = new File(['www.example.com'], 'subs.txt', { type: 'text/plain' });
    fireEvent.change(files[0], { target: { files: [xml] } });
    fireEvent.change(files[1], { target: { files: [list] } });
    expect(props.setImportNmapFile).toHaveBeenCalledWith(xml);
    expect(props.setImportSubdomainsFile).toHaveBeenCalledWith(list);

    fireEvent.change(screen.getByPlaceholderText(/paste nmap xml/i), { target: { value: '<nmaprun/>' } });
    expect(props.setImportNmapText).toHaveBeenCalledWith('<nmaprun/>');
    fireEvent.change(screen.getByPlaceholderText(/paste subdomains/i), { target: { value: 'www.example.com' } });
    expect(props.setImportSubdomainsText).toHaveBeenCalledWith('www.example.com');

    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[0]);
    expect(props.handleImportNmap).toHaveBeenCalledWith(false);
    fireEvent.click(screen.getAllByRole('button', { name: /import to selected workspace/i })[0]);
    expect(props.handleImportNmap).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getAllByRole('button', { name: /import to default/i })[1]);
    expect(props.handleImportSubdomains).toHaveBeenCalledWith(false);
    fireEvent.click(screen.getAllByRole('button', { name: /import to selected workspace/i })[1]);
    expect(props.handleImportSubdomains).toHaveBeenCalledWith(true);
  });

  it('renders import results, errors, and hides workspace buttons without a workspace', () => {
    render(<ImportTab {...makeProps({
      importError: 'invalid XML',
      nmapImportResult: { hostsProcessed: 10, hostsUp: 3, portsFound: 12, webEndpointsFound: 2, errors: ['host skipped'] },
      subdomainImportResult: { subdomainsLoaded: 42, duplicatesRemoved: 5, invalidEntries: 1, errors: ['bad line'] },
    })} />);
    expect(screen.getAllByText('invalid XML')).toHaveLength(2);
    expect(screen.getByText(/Hosts processed:/)).toHaveTextContent('10');
    expect(screen.getByText(/Hosts up:/)).toHaveTextContent('3');
    expect(screen.getByText(/Open ports:/)).toHaveTextContent('12');
    expect(screen.getByText(/Web endpoints:/)).toHaveTextContent('2');
    expect(screen.getByText(/Errors: host skipped/)).toBeInTheDocument();
    expect(screen.getByText(/Loaded:/)).toHaveTextContent('42');
    expect(screen.getByText(/Duplicates removed:/)).toHaveTextContent('5');
    expect(screen.getByText(/Invalid entries:/)).toHaveTextContent('1');
    expect(screen.getByText(/Errors: bad line/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /selected workspace/i })).not.toBeInTheDocument();
  });
});

describe('InspectorTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'inspector', handleInspect: vi.fn(), handleReplay: vi.fn(),
      inspectAllowPrivate: false, inspectError: '', inspectHeaders: 'X-Test: 1',
      inspectMethod: 'GET', inspectResult: null, inspectTimeout: 10,
      inspectURL: 'https://example.com/path', isInspecting: false,
      parseCustomHeaders, setInspectAllowPrivate: vi.fn(), setInspectError: vi.fn(),
      setInspectHeaders: vi.fn(), setInspectMethod: vi.fn(), setInspectResult: vi.fn(),
      setInspectTimeout: vi.fn(), setInspectURL: vi.fn(), ...overrides,
    } as any;
  }

  it('wires URL, method, headers, timeout, private toggle, inspect and clear', () => {
    const props = makeProps();
    const { container } = render(<InspectorTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('https://example.com/path'), { target: { value: 'https://other.com' } });
    expect(props.setInspectURL).toHaveBeenCalledWith('https://other.com');
    fireEvent.change(container.querySelector('select')!, { target: { value: 'HEAD' } });
    expect(props.setInspectMethod).toHaveBeenCalledWith('HEAD');
    fireEvent.change(screen.getByDisplayValue('X-Test: 1'), { target: { value: 'X-Other: 2' } });
    expect(props.setInspectHeaders).toHaveBeenCalledWith('X-Other: 2');
    fireEvent.change(container.querySelector('input[type="number"]')!, { target: { value: '30' } });
    expect(props.setInspectTimeout).toHaveBeenCalledWith(30);
    fireEvent.click(screen.getByRole('checkbox'));
    expect(props.setInspectAllowPrivate).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByRole('button', { name: /^inspect$/i }));
    expect(props.handleInspect).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^clear$/i }));
    expect(props.setInspectURL).toHaveBeenCalledWith('');
    expect(props.setInspectHeaders).toHaveBeenCalledWith('');
    expect(props.setInspectResult).toHaveBeenCalledWith(null);
    expect(props.setInspectError).toHaveBeenCalledWith('');
  });

  it('disables inspect without a URL or while inspecting, and shows errors', () => {
    const { rerender } = render(<InspectorTab {...makeProps({ inspectURL: '  ', inspectError: 'host not allowed' })} />);
    expect(screen.getByRole('button', { name: /^inspect$/i })).toBeDisabled();
    expect(screen.getByText('host not allowed')).toBeInTheDocument();
    rerender(<InspectorTab {...makeProps({ isInspecting: true })} />);
    expect(screen.getByRole('button', { name: /inspecting/i })).toBeDisabled();
  });

  it('renders request/response/TLS and runs bounded replays', () => {
    const props = makeProps({
      inspectResult: {
        request: { method: 'GET', url: 'https://example.com/path', headers: { Host: 'example.com', 'X-Test': '1' }, body: 'payload' },
        response: {
          statusCode: 200, bodyTruncated: true,
          headers: { 'Content-Type': 'text/html', Server: 'nginx' },
          body: '<html>hi</html>',
          tls: { version: 'TLS 1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384', verified: true, subject: 'CN=example.com', issuer: 'CN=CA', expiresAt: '2027-01-01', daysRemaining: 200 },
        },
      },
    });
    render(<InspectorTab {...props} />);
    expect(screen.getByText(/REQUEST GET https:\/\/example\.com\/path/)).toBeInTheDocument();
    expect(screen.getByText(/RESPONSE HTTP\/1\.1 200 \(body truncated to 64 KiB\)/)).toBeInTheDocument();
    expect(screen.getByText(/Content-Type:/)).toBeInTheDocument();
    expect(screen.getByText('<html>hi</html>')).toBeInTheDocument();
    expect(screen.getByText(/TLS: TLS 1\.3 TLS_AES_256_GCM_SHA384 \(verified: yes\)/)).toBeInTheDocument();
    expect(screen.getByText(/Expires: 2027-01-01 \(200 days\)/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /replay as head/i }));
    expect(props.handleReplay).toHaveBeenCalledWith({ method: 'HEAD' });
    fireEvent.click(screen.getByRole('button', { name: /replay as options/i }));
    expect(props.handleReplay).toHaveBeenCalledWith({ method: 'OPTIONS' });
    fireEvent.click(screen.getByRole('button', { name: /replay \+ test header/i }));
    expect(props.handleReplay).toHaveBeenCalledWith({ headers: { 'X-Test': '1', 'X-Test-Replay': 'true' } });
    fireEvent.click(screen.getByRole('button', { name: /replay \+ custom ua/i }));
    expect(props.handleReplay).toHaveBeenCalledWith({ headers: { 'X-Test': '1', 'User-Agent': 'Codexa Replay Test' } });
  });

  it('renders empty-body response without TLS or request body', () => {
    render(<InspectorTab {...makeProps({
      inspectResult: {
        request: { method: 'HEAD', url: 'https://example.com', headers: {}, body: '' },
        response: { statusCode: 204, bodyTruncated: false, headers: {}, body: '', tls: null },
      },
    })} />);
    expect(screen.getByText(/RESPONSE HTTP\/1\.1 204/)).toBeInTheDocument();
    expect(screen.getByText('(empty)')).toBeInTheDocument();
  });
});

describe('PlaybookTab', () => {
  const kb = {
    entries: [
      { id: 'csp-missing', title: { en: 'Missing CSP', my: 'CSP မရှိပါ' } },
      { id: 'hsts-missing', title: { en: 'Missing HSTS', my: '' } },
    ],
  };
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'playbook', detectedTechStack: 'Nginx',
      guideText: vi.fn(() => 'mechanism text'), playbookLang: 'en', playbookQuery: '',
      remediationKB: kb, setFindingDrawerId: vi.fn(), setPlaybookLang: vi.fn(),
      setPlaybookQuery: vi.fn(), setPlaybookStack: vi.fn(), ...overrides,
    } as any;
  }

  it('lists guides, switches language, searches and opens a guide', () => {
    const props = makeProps();
    const { rerender } = render(<PlaybookTab {...props} />);
    expect(screen.getByText('Missing CSP')).toBeInTheDocument();
    expect(screen.getAllByText('mechanism text')).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'မြန်မာ' }));
    expect(props.setPlaybookLang).toHaveBeenCalledWith('my');
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(props.setPlaybookLang).toHaveBeenCalledWith('en');
    fireEvent.change(screen.getByPlaceholderText(/search finding id/i), { target: { value: 'csp' } });
    expect(props.setPlaybookQuery).toHaveBeenCalledWith('csp');
    fireEvent.click(screen.getByRole('button', { name: /csp-missing/ }));
    expect(props.setFindingDrawerId).toHaveBeenCalledWith('csp-missing');
    expect(props.setPlaybookStack).toHaveBeenCalledWith('Nginx');

    rerender(<PlaybookTab {...makeProps({ playbookQuery: 'hsts', playbookLang: 'my' })} />);
    expect(screen.queryByText('Missing CSP')).not.toBeInTheDocument();
    // Falls back to English title when Myanmar title is empty.
    expect(screen.getByText('Missing HSTS')).toBeInTheDocument();
    rerender(<PlaybookTab {...makeProps({ playbookLang: 'my' })} />);
    expect(screen.getByText('CSP မရှိပါ')).toBeInTheDocument();
    rerender(<PlaybookTab {...makeProps({ remediationKB: null })} />);
    expect(screen.queryByText(/csp-missing/)).not.toBeInTheDocument();
  });
});

describe('AboutTab', () => {
  it('describes modules, CLI and authorized-use warning; hidden when inactive', () => {
    const { rerender } = render(<AboutTab activeTab="about" />);
    expect(screen.getByText('CODEXA SCANNER')).toBeInTheDocument();
    expect(screen.getByText('Version 1.4.0')).toBeInTheDocument();
    expect(screen.getByText('Port Scanner')).toBeInTheDocument();
    expect(screen.getByText('Web Audit')).toBeInTheDocument();
    expect(screen.getByText(/Headless Web Audit CLI/)).toBeInTheDocument();
    expect(screen.getByText(/Authorized Use Only/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /github\.com\/hidecard\/codexa-scanner/ })).toHaveAttribute('href', 'https://github.com/hidecard/codexa-scanner');
    rerender(<AboutTab activeTab="dashboard" />);
    expect(screen.queryByText('CODEXA SCANNER')).not.toBeInTheDocument();
  });
});

describe('CommandPalette', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      commandPaletteOpen: true, isPaused: false, loadCVEFeed: vi.fn(),
      loadWorkspaces: vi.fn(), paletteQuery: '', refreshHistory: vi.fn(),
      setActiveTab: vi.fn(), setCommandPaletteOpen: vi.fn(), setPaletteQuery: vi.fn(),
      syncCVEFeed: vi.fn(), togglePause: vi.fn(), ...overrides,
    } as any;
  }

  it('navigates to modules with their data loads and closes', () => {
    const props = makeProps();
    render(<CommandPalette {...props} />);
    fireEvent.change(screen.getByPlaceholderText(/go to module or action/i), { target: { value: 'hist' } });
    expect(props.setPaletteQuery).toHaveBeenCalledWith('hist');
    fireEvent.click(screen.getByRole('button', { name: /^dashboard module$/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('dashboard');
    fireEvent.click(screen.getByRole('button', { name: /^history module$/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('history');
    expect(props.refreshHistory).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^asset tree module$/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('assetTree');
    fireEvent.click(screen.getByRole('button', { name: /^workspaces module$/i }));
    expect(props.loadWorkspaces).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^ports module$/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('scanner');
    expect(props.setCommandPaletteOpen).toHaveBeenCalledWith(false);
  });

  it('runs palette actions', () => {
    const props = makeProps();
    const { rerender } = render(<CommandPalette {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /refresh history action/i }));
    expect(props.refreshHistory).toHaveBeenCalled();
    expect(props.setActiveTab).toHaveBeenCalledWith('history');
    fireEvent.click(screen.getByRole('button', { name: /pause scans action/i }));
    expect(props.togglePause).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /open cve feed module/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('cvefeed');
    expect(props.loadCVEFeed).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /sync live cve feed action/i }));
    expect(props.syncCVEFeed).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /open workspaces tab action/i }));
    fireEvent.click(screen.getByRole('button', { name: /create workspace action/i }));
    fireEvent.click(screen.getByRole('button', { name: /assign history to workspace action/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('workspaces');
    fireEvent.click(screen.getByRole('button', { name: /import nmap xml/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('import');
    fireEvent.click(screen.getByRole('button', { name: /http inspector & replay action/i }));
    expect(props.setActiveTab).toHaveBeenCalledWith('inspector');

    rerender(<CommandPalette {...makeProps({ isPaused: true })} />);
    expect(screen.getByRole('button', { name: /resume scans action/i })).toBeInTheDocument();
  });

  it('closes on backdrop click but not on panel click; hidden when closed', () => {
    const props = makeProps();
    const { container, rerender } = render(<CommandPalette {...props} />);
    fireEvent.click(screen.getByPlaceholderText(/go to module or action/i));
    expect(props.setCommandPaletteOpen).not.toHaveBeenCalled();
    fireEvent.click(container.firstElementChild!);
    expect(props.setCommandPaletteOpen).toHaveBeenCalledWith(false);
    rerender(<CommandPalette {...makeProps({ commandPaletteOpen: false })} />);
    expect(screen.queryByPlaceholderText(/go to module or action/i)).not.toBeInTheDocument();
  });
});

describe('FindingDrawer', () => {
  const guide = {
    title: { en: 'Missing CSP', my: 'CSP မရှိပါ' }, severity: 'medium', priority: 'P1', changeRisk: 'low',
    relatedFindings: ['hsts-missing'], references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP'],
    stacks: {
      Nginx: { file: 'nginx.conf', location: 'server block', before: '# none', after: "add_header Content-Security-Policy \"default-src 'self'\";", deploy: 'nginx -t && reload', verify: 'curl -I', rollback: 'remove header' },
    },
  };
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      detectedTechStack: 'Nginx', findingDrawerHistoryId: 7, findingDrawerId: 'csp-missing',
      findingNotes: [{ id: 1, historyId: 7, findingId: 'csp-missing', note: 'checked with owner' }, { id: 2, historyId: 7, findingId: 'other', note: 'unrelated' }],
      findingTags: [{ id: 1, historyId: 7, findingId: 'csp-missing', tag: 'needs_review' }],
      guideList: vi.fn((_g: unknown, key: string) => [`${key} item`]),
      guideText: vi.fn((_g: unknown, key: string) => `${key} text`),
      handleSetFindingNote: vi.fn(), handleSetFindingTag: vi.fn(),
      lookupGuide: vi.fn(() => guide), newNote: '  follow up  ', newTag: 'verified',
      playbookLang: 'en', playbookStack: 'Nginx', remediationKB: { stacks: ['Nginx', 'Laravel'] },
      setFindingDrawerId: vi.fn(), setNewNote: vi.fn(), setNewTag: vi.fn(),
      setPlaybookLang: vi.fn(), setPlaybookStack: vi.fn(), ...overrides,
    } as any;
  }

  it('renders the full guide with stack fix, triage save flows and language switch', () => {
    const props = makeProps();
    render(<FindingDrawer {...props} />);
    expect(screen.getByText('Missing CSP')).toBeInTheDocument();
    expect(screen.getByText(/Severity: medium/)).toBeInTheDocument();
    expect(screen.getByText('mechanism text')).toBeInTheDocument();
    expect(screen.getByText('prerequisites item')).toBeInTheDocument();
    expect(screen.getByText(/Target file\/path:/)).toHaveTextContent('nginx.conf');
    expect(screen.getByText(/add_header Content-Security-Policy/)).toBeInTheDocument();
    expect(screen.getByText('hsts-missing')).toBeInTheDocument();
    expect(screen.getByText(/developer\.mozilla\.org/)).toBeInTheDocument();
    expect(screen.getByText('needs_review')).toBeInTheDocument();
    expect(screen.getByText('checked with owner')).toBeInTheDocument();
    expect(screen.queryByText('unrelated')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/finding tag/i), { target: { value: 'accepted_risk' } });
    expect(props.setNewTag).toHaveBeenCalledWith('accepted_risk');
    fireEvent.click(screen.getByRole('button', { name: /save tag/i }));
    expect(props.handleSetFindingTag).toHaveBeenCalledWith('csp-missing', 'verified');
    fireEvent.change(screen.getByLabelText(/finding note/i), { target: { value: 'new note' } });
    expect(props.setNewNote).toHaveBeenCalledWith('new note');
    fireEvent.click(screen.getByRole('button', { name: /save note/i }));
    expect(props.handleSetFindingNote).toHaveBeenCalledWith('csp-missing', 'follow up');

    fireEvent.click(screen.getByRole('button', { name: 'Laravel' }));
    expect(props.setPlaybookStack).toHaveBeenCalledWith('Laravel');
    fireEvent.click(screen.getByRole('button', { name: 'မြန်မာ' }));
    expect(props.setPlaybookLang).toHaveBeenCalledWith('my');
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(props.setPlaybookLang).toHaveBeenCalledWith('en');
    fireEvent.click(screen.getByRole('button', { name: /^close$/i }));
    expect(props.setFindingDrawerId).toHaveBeenCalledWith(null);
  });

  it('shows no-guide and no-history triage states; backdrop closes', () => {
    const props = makeProps({ lookupGuide: vi.fn(() => null), findingDrawerHistoryId: null, remediationKB: null, newNote: '' });
    const { container } = render(<FindingDrawer {...props} />);
    expect(screen.getByText('Remediation guide')).toBeInTheDocument();
    expect(screen.getByText(/No embedded guide for this finding ID/)).toBeInTheDocument();
    expect(screen.getByText(/Open this finding from a saved history record/)).toBeInTheDocument();
    fireEvent.click(container.firstElementChild!);
    expect(props.setFindingDrawerId).toHaveBeenCalledWith(null);
  });

  it('falls back to detected stack, then reports missing stack snippet', () => {
    const { rerender } = render(<FindingDrawer {...makeProps({ playbookStack: 'Laravel' })} />);
    // Laravel has no snippet, so the detected Nginx fix is used.
    expect(screen.getByText(/Target file\/path:/)).toHaveTextContent('nginx.conf');
    rerender(<FindingDrawer {...makeProps({ playbookStack: 'Laravel', detectedTechStack: 'Express', playbookLang: 'my' })} />);
    expect(screen.getByText('CSP မရှိပါ')).toBeInTheDocument();
    expect(screen.getByText(/No stack-specific snippet available/)).toBeInTheDocument();
    expect(screen.getByText(/Detected: Express/)).toBeInTheDocument();
  });

  it('renders nothing without a finding id', () => {
    render(<FindingDrawer {...makeProps({ findingDrawerId: null })} />);
    expect(screen.queryByText(/analyst triage/i)).not.toBeInTheDocument();
  });
});

describe('AssetTreeTab', () => {
  const nodes = [{
    id: 'root:example.com', type: 'root', label: 'example.com', status: '', meta: '', children: [
      { id: 'finding:1', type: 'finding', label: 'CSP missing', status: 'high', meta: 'history 7', findingId: 'csp-missing', historyId: 7, children: [] },
      { id: 'svc:443', type: 'service', label: '443/tcp https', status: 'open', meta: 'nginx', children: [] },
    ],
  }] as any;

  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'assetTree', assetTreeExpanded: new Set(['root:example.com']),
      assetTreeNodes: nodes, assetTreeQuery: '', assetTreeSelected: null,
      expandAllAssetTree: vi.fn(), exportAssetTreeJSON: vi.fn(),
      exportAssetTreePNG: vi.fn(), exportAssetTreeSVG: vi.fn(),
      historyEntries: [{ id: 7 }], selectAssetTreeNode: vi.fn(),
      setAssetTreeExpanded: vi.fn(), setAssetTreeQuery: vi.fn(),
      setFindingDrawerHistoryId: vi.fn(), setFindingDrawerId: vi.fn(),
      toggleAssetTreeNode: vi.fn(), ...overrides,
    } as any;
  }

  it('renders expanded tree, filters, exports, expand/collapse and node clicks', () => {
    const props = makeProps();
    render(<AssetTreeTab {...props} />);
    expect(screen.getByText(/1 root\(s\) · 1 history record\(s\)/)).toBeInTheDocument();
    expect(screen.getByText('CSP missing')).toBeInTheDocument();
    expect(screen.getByText(/Click a node to inspect/)).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText(/filter assets/i), { target: { value: 'csp' } });
    expect(props.setAssetTreeQuery).toHaveBeenCalledWith('csp');
    fireEvent.click(screen.getByRole('button', { name: /expand all/i }));
    expect(props.expandAllAssetTree).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /collapse all/i }));
    expect(props.setAssetTreeExpanded).toHaveBeenCalledWith(new Set());
    fireEvent.click(screen.getByRole('button', { name: /export json/i }));
    expect(props.exportAssetTreeJSON).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /export svg/i }));
    expect(props.exportAssetTreeSVG).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /export png/i }));
    expect(props.exportAssetTreePNG).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /collapse example\.com/i }));
    expect(props.toggleAssetTreeNode).toHaveBeenCalledWith('root:example.com');
    fireEvent.click(screen.getByRole('button', { name: /csp missing/i }));
    expect(props.selectAssetTreeNode).toHaveBeenCalledWith(nodes[0].children[0]);
  });

  it('shows selected finding node details and opens its remediation guide', () => {
    const props = makeProps({ assetTreeSelected: nodes[0].children[0] });
    render(<AssetTreeTab {...props} />);
    expect(screen.getByText('Selected node')).toBeInTheDocument();
    expect(screen.getAllByText('finding').length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: /open remediation guide/i }));
    expect(props.setFindingDrawerId).toHaveBeenCalledWith('csp-missing');
    expect(props.setFindingDrawerHistoryId).toHaveBeenCalledWith(7);
  });

  it('shows empty state with disabled actions', () => {
    render(<AssetTreeTab {...makeProps({ assetTreeNodes: [], historyEntries: [] })} />);
    expect(screen.getByText(/No matching asset data/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /export json/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /expand all/i })).toBeDisabled();
  });
});
