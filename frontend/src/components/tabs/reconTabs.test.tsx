import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { DnsTab } from './DnsTab';
import { IpTab } from './IpTab';
import { SubdomainsTab } from './SubdomainsTab';
import { TlsTab } from './TlsTab';
import { FuzzerTab } from './FuzzerTab';

beforeEach(() => vi.clearAllMocks());

describe('DnsTab', () => {
  const base = {
    activeTab: 'dns', dnsDomain: 'example.com', dnsResult: null,
    includeRDAP: false, isReconBusy: false, runDNSIntelligence: vi.fn(),
    setDnsDomain: vi.fn(), setIncludeRDAP: vi.fn(),
  } as any;

  it('wires domain input, RDAP toggle and run button', () => {
    const props = { ...base, runDNSIntelligence: vi.fn(), setDnsDomain: vi.fn(), setIncludeRDAP: vi.fn() };
    render(<DnsTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('example.com'), { target: { value: 'other.example.com' } });
    expect(props.setDnsDomain).toHaveBeenCalledWith('other.example.com');
    fireEvent.click(screen.getByRole('checkbox'));
    expect(props.setIncludeRDAP).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByRole('button', { name: /inspect dns records/i }));
    expect(props.runDNSIntelligence).toHaveBeenCalled();
  });

  it('renders records, empty record types, PTR, RDAP and errors', () => {
    const dnsResult = {
      domain: 'example.com',
      errors: ['MX lookup timed out'],
      a: ['93.184.216.34'], aaaa: [], mx: ['10 mail.example.com'], ns: ['ns1.example.com'],
      txt: ['v=spf1 -all'], spf: ['v=spf1 -all'], dmarc: [],
      ptr: { '93.184.216.34': ['example.com', 'www.example.com'] },
      rdap: [
        { ip: '93.184.216.34', networkHandle: 'NET-93', name: 'EXAMPLE-NET', country: 'US' },
        { ip: '2001:db8::1', networkHandle: '', name: '', country: '' },
      ],
    };
    render(<DnsTab {...base} dnsResult={dnsResult} includeRDAP />);
    expect(screen.getByText(/DNS intelligence · example\.com/)).toBeInTheDocument();
    expect(screen.getByText('MX lookup timed out')).toBeInTheDocument();
    expect(screen.getByText('93.184.216.34')).toBeInTheDocument();
    expect(screen.getByText('10 mail.example.com')).toBeInTheDocument();
    expect(screen.getAllByText('No record found')).toHaveLength(2);
    expect(screen.getByText(/93\.184\.216\.34: example\.com, www\.example\.com/)).toBeInTheDocument();
    expect(screen.getByText(/RDAP 93\.184\.216\.34 · Registry NET-93 · EXAMPLE-NET · US/)).toBeInTheDocument();
    expect(screen.getByText(/Registry unknown · unknown network · country unknown/)).toBeInTheDocument();
  });

  it('shows busy state and hides when inactive', () => {
    const { rerender } = render(<DnsTab {...base} isReconBusy />);
    expect(screen.getByRole('button', { name: /resolving records/i })).toBeDisabled();
    rerender(<DnsTab {...base} activeTab="ip" />);
    expect(screen.queryByRole('button', { name: /inspect dns/i })).not.toBeInTheDocument();
  });
});

describe('IpTab', () => {
  const base = {
    activeTab: 'ip', ipResult: null, ipTarget: '8.8.8.8', isReconBusy: false,
    runIPInformation: vi.fn(), setIpTarget: vi.fn(),
  } as any;

  it('wires input and run button', () => {
    const props = { ...base, runIPInformation: vi.fn(), setIpTarget: vi.fn() };
    render(<IpTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('8.8.8.8'), { target: { value: '1.1.1.1' } });
    expect(props.setIpTarget).toHaveBeenCalledWith('1.1.1.1');
    fireEvent.click(screen.getByRole('button', { name: /inspect ip information/i }));
    expect(props.runIPInformation).toHaveBeenCalled();
  });

  it('renders classification, PTR, RDAP metadata and sources', () => {
    const ipResult = {
      ip: '8.8.8.8', addressClass: 'public', errors: ['RDAP rate limited'],
      reverseDns: ['dns.google'],
      rdap: { networkHandle: 'NET-8', name: 'GOOGLE', country: 'US', source: 'rdap.arin.net' },
      sources: ['local classification', 'PTR', 'RDAP'],
    };
    render(<IpTab {...base} ipResult={ipResult} />);
    expect(screen.getByText(/IP information · 8\.8\.8\.8/)).toBeInTheDocument();
    expect(screen.getByText('public')).toBeInTheDocument();
    expect(screen.getByText('dns.google')).toBeInTheDocument();
    expect(screen.getByText(/Network handle: NET-8/)).toBeInTheDocument();
    expect(screen.getByText(/Registry country field: US/)).toBeInTheDocument();
    expect(screen.getByText(/Source: rdap\.arin\.net/)).toBeInTheDocument();
    expect(screen.getByText(/Sources: local classification · PTR · RDAP/)).toBeInTheDocument();
  });

  it('renders fallbacks for a private address with no PTR or RDAP', () => {
    const ipResult = { ip: '', addressClass: '', errors: [], reverseDns: [], rdap: null, sources: ['local classification'] };
    render(<IpTab {...base} ipTarget="192.168.1.5" ipResult={ipResult} isReconBusy />);
    expect(screen.getByText(/IP information · 192\.168\.1\.5/)).toBeInTheDocument();
    expect(screen.getByText('No PTR name returned')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /inspecting ip/i })).toBeDisabled();
  });
});

describe('SubdomainsTab', () => {
  const base = {
    activeTab: 'subdomains', addSubdomainsToHTTP: vi.fn(), isReconBusy: false,
    runSubdomainDiscovery: vi.fn(), setSubdomain: vi.fn(), setSubdomainWordlist: vi.fn(),
    setUseDNSBrute: vi.fn(), subdomain: 'example.com', subdomainResult: null,
    subdomainWordlist: 'www\napi', useDNSBrute: false,
  } as any;

  it('wires domain, wordlist toggle and run button; wordlist only when brute enabled', () => {
    const props = { ...base, setSubdomain: vi.fn(), setUseDNSBrute: vi.fn(), runSubdomainDiscovery: vi.fn() };
    const { rerender } = render(<SubdomainsTab {...props} />);
    expect(screen.queryByDisplayValue(/www/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByDisplayValue('example.com'), { target: { value: 'other.com' } });
    expect(props.setSubdomain).toHaveBeenCalledWith('other.com');
    fireEvent.click(screen.getByRole('checkbox'));
    expect(props.setUseDNSBrute).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByRole('button', { name: /query certificate transparency/i }));
    expect(props.runSubdomainDiscovery).toHaveBeenCalled();

    const bruteProps = { ...props, useDNSBrute: true, setSubdomainWordlist: vi.fn() };
    rerender(<SubdomainsTab {...bruteProps} />);
    fireEvent.change(screen.getByDisplayValue(/www/), { target: { value: 'mail' } });
    expect(bruteProps.setSubdomainWordlist).toHaveBeenCalledWith('mail');
  });

  it('renders discovered names, errors and sends them to Web Audit', () => {
    const props = {
      ...base, addSubdomainsToHTTP: vi.fn(),
      subdomainResult: { domain: 'example.com', names: ['www.example.com', 'api.example.com'], errors: ['crt.sh slow'] },
    };
    render(<SubdomainsTab {...props} />);
    expect(screen.getByText(/2 names · example\.com/)).toBeInTheDocument();
    expect(screen.getByText('www.example.com')).toBeInTheDocument();
    expect(screen.getByText('crt.sh slow')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /send first 100 to web audit/i }));
    expect(props.addSubdomainsToHTTP).toHaveBeenCalled();
  });

  it('disables send-to-audit with zero names and shows busy state', () => {
    render(<SubdomainsTab {...base} isReconBusy subdomainResult={{ domain: 'example.com', names: [], errors: [] }} />);
    expect(screen.getByRole('button', { name: /send first 100/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /enumerating/i })).toBeDisabled();
  });
});

describe('TlsTab', () => {
  const base = {
    activeTab: 'tls', getTLSProbeColor: vi.fn(() => 'probe-class'),
    getTLSProbeLabel: vi.fn((s: string) => (s === 'supported' ? 'Supported' : 'Not supported')),
    isReconBusy: false, runTLSInspector: vi.fn(), setTlsTarget: vi.fn(),
    tlsResult: null, tlsTarget: 'example.com:443',
  } as any;

  it('wires target input and run button', () => {
    const props = { ...base, runTLSInspector: vi.fn(), setTlsTarget: vi.fn() };
    render(<TlsTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('example.com:443'), { target: { value: 'other.com' } });
    expect(props.setTlsTarget).toHaveBeenCalledWith('other.com');
    fireEvent.click(screen.getByRole('button', { name: /inspect certificate/i }));
    expect(props.runTLSInspector).toHaveBeenCalled();
  });

  it('renders a trusted cert with HTTP/2, HTTP/3, weak ciphers and legacy probes', () => {
    const tlsResult = {
      host: 'example.com', port: 443, validationError: '',
      tlsVersion: 'TLS 1.3', cipherSuite: 'TLS_AES_128_GCM_SHA256', negotiatedProtocol: 'h2',
      trusted: true, selfSigned: false, subject: 'CN=example.com', issuer: 'CN=Example CA',
      notAfter: '2027-06-01T00:00:00Z', daysRemaining: 300,
      http2Supported: true, http3Advertised: true, http3Advertisement: 'h3=":443"',
      weakCipherWarning: 'Legacy cipher accepted', weakTls12Ciphers: ['TLS_RSA_WITH_3DES_EDE_CBC_SHA'],
      tls10Status: 'supported', tls10Error: '', tls11Status: 'not-supported', tls11Error: 'protocol_version alert',
      sans: ['example.com', 'www.example.com'],
    };
    render(<TlsTab {...base} tlsResult={tlsResult} />);
    expect(screen.getByText(/TLS details · example\.com:443/)).toBeInTheDocument();
    expect(screen.getByText(/Negotiated: TLS 1\.3 · TLS_AES_128_GCM_SHA256 · h2/)).toBeInTheDocument();
    expect(screen.getByText('Certificate trusted')).toBeInTheDocument();
    expect(screen.getByText(/Subject: CN=example\.com/)).toBeInTheDocument();
    expect(screen.getByText(/300 day\(s\) remaining/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP\/2: Negotiated via ALPN/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP\/3: Advertised/)).toBeInTheDocument();
    expect(screen.getByText('Legacy cipher accepted')).toBeInTheDocument();
    expect(screen.getByText(/TLS_RSA_WITH_3DES_EDE_CBC_SHA/)).toBeInTheDocument();
    expect(screen.getByText(/TLS 1\.0 · Supported/)).toBeInTheDocument();
    expect(screen.getByText(/TLS 1\.1 · Not supported/)).toBeInTheDocument();
    expect(screen.getByText('protocol_version alert')).toBeInTheDocument();
    expect(screen.getByText('www.example.com')).toBeInTheDocument();
  });

  it('renders an untrusted self-signed result with fallbacks', () => {
    const tlsResult = {
      host: 'lab.local', port: 8443, validationError: 'x509: certificate signed by unknown authority',
      tlsVersion: '', cipherSuite: '', negotiatedProtocol: '',
      trusted: false, selfSigned: true, subject: '', issuer: '', notAfter: '', daysRemaining: 0,
      http2Supported: false, http3Advertised: false, http3Advertisement: '',
      weakCipherWarning: '', weakTls12Ciphers: [], tls10Status: '', tls11Status: '', sans: [],
    };
    render(<TlsTab {...base} tlsResult={tlsResult} isReconBusy />);
    expect(screen.getByText(/unknown authority/)).toBeInTheDocument();
    expect(screen.getByText(/Negotiated: Unavailable · No cipher/)).toBeInTheDocument();
    expect(screen.getByText(/Certificate not verified · Self-signed/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP\/2: Not negotiated/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP\/3: Not advertised/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /inspecting tls/i })).toBeDisabled();
  });
});

describe('FuzzerTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'fuzzer', fuzzBaseURL: 'https://example.com', fuzzConcurrency: 5,
      fuzzDelayMs: 0, fuzzJitterMs: 0, fuzzResult: null, fuzzRps: 0,
      fuzzWordlist: '/admin\n/robots.txt', isPaused: false, isReconBusy: false,
      proxyURL: '', runPathFuzzer: vi.fn(), setFuzzBaseURL: vi.fn(),
      setFuzzConcurrency: vi.fn(), setFuzzDelayMs: vi.fn(), setFuzzJitterMs: vi.fn(),
      setFuzzRps: vi.fn(), setFuzzWordlist: vi.fn(), setProxyURL: vi.fn(), togglePause: vi.fn(),
      ...overrides,
    } as any;
  }

  it('wires base URL, rate controls, proxy, wordlist, pause and run', () => {
    const props = makeProps();
    const { container } = render(<FuzzerTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('https://example.com'), { target: { value: 'https://other.com' } });
    expect(props.setFuzzBaseURL).toHaveBeenCalledWith('https://other.com');
    const numbers = container.querySelectorAll('input[type="number"]');
    fireEvent.change(numbers[0], { target: { value: '8' } });
    fireEvent.change(numbers[1], { target: { value: '100' } });
    fireEvent.change(numbers[2], { target: { value: '3' } });
    fireEvent.change(numbers[3], { target: { value: '50' } });
    expect(props.setFuzzConcurrency).toHaveBeenCalledWith(8);
    expect(props.setFuzzDelayMs).toHaveBeenCalledWith(100);
    expect(props.setFuzzRps).toHaveBeenCalledWith(3);
    expect(props.setFuzzJitterMs).toHaveBeenCalledWith(50);
    fireEvent.change(screen.getByPlaceholderText(/127\.0\.0\.1:8080/), { target: { value: 'http://127.0.0.1:8080' } });
    expect(props.setProxyURL).toHaveBeenCalledWith('http://127.0.0.1:8080');
    fireEvent.change(screen.getByDisplayValue(/\/admin/), { target: { value: '/login' } });
    expect(props.setFuzzWordlist).toHaveBeenCalledWith('/login');
    fireEvent.click(screen.getByRole('button', { name: /^pause$/i }));
    expect(props.togglePause).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /run head-only path checks/i }));
    expect(props.runPathFuzzer).toHaveBeenCalled();
  });

  it('framework presets merge paths without duplicates; reset restores defaults', () => {
    const props = makeProps({ fuzzWordlist: '/robots.txt\n/custom' });
    render(<FuzzerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Next.js' }));
    const updater = props.setFuzzWordlist.mock.calls[0][0];
    expect(typeof updater).toBe('function');
    const merged = updater('/robots.txt\n/custom');
    expect(merged.split('\n')).toContain('/_next/static/');
    expect(merged.split('\n').filter((p: string) => p === '/robots.txt')).toHaveLength(1);
    for (const label of ['Vite/SPA', 'Laravel', 'Django', 'Spring', 'Env/VCS/API']) {
      fireEvent.click(screen.getByRole('button', { name: label }));
    }
    expect(props.setFuzzWordlist).toHaveBeenCalledTimes(6);
    fireEvent.click(screen.getByRole('button', { name: /reset default/i }));
    expect(props.setFuzzWordlist).toHaveBeenLastCalledWith('/admin\n/dashboard\n/robots.txt\n/.well-known/security.txt');
  });

  it('renders fuzz results with known and unknown sizes plus error', () => {
    const fuzzResult = {
      baseUrl: 'https://example.com', error: 'one path timed out',
      paths: [
        { url: 'https://example.com/admin', statusCode: 200, contentLength: 1234 },
        { url: 'https://example.com/.env', statusCode: 403, contentLength: -1 },
      ],
    };
    render(<FuzzerTab {...makeProps({ fuzzResult, isPaused: true })} />);
    expect(screen.getByText(/2 candidate paths · https:\/\/example\.com/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP 200 · 1234 B/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP 403 · size unknown/)).toBeInTheDocument();
    expect(screen.getByText('one path timed out')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^resume$/i })).toBeInTheDocument();
  });

  it('shows busy state and hides when inactive', () => {
    const { rerender } = render(<FuzzerTab {...makeProps({ isReconBusy: true })} />);
    expect(screen.getByRole('button', { name: /checking paths/i })).toBeDisabled();
    rerender(<FuzzerTab {...makeProps({ activeTab: 'dns' })} />);
    expect(screen.queryByRole('button', { name: /path checks/i })).not.toBeInTheDocument();
  });
});
