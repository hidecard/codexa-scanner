import { describe, it, expect, vi } from 'vitest';
import { errorMessage, loadRuleFile, parseCustomHeaders } from './helpers';
import { verificationCommands } from './verification';

describe('errorMessage', () => {
  it('prefers Error message, then string, then fallback', () => {
    expect(errorMessage(new Error('db locked'), 'fallback')).toBe('db locked');
    expect(errorMessage(new Error(''), 'fallback')).toBe('fallback');
    expect(errorMessage('plain failure', 'fallback')).toBe('plain failure');
    expect(errorMessage('', 'fallback')).toBe('fallback');
    expect(errorMessage(null, 'fallback')).toBe('fallback');
    expect(errorMessage(42, 'fallback')).toBe('fallback');
  });
});

describe('loadRuleFile', () => {
  it('does nothing without a file and loads text + name with one', async () => {
    const setText = vi.fn();
    const setName = vi.fn();
    await loadRuleFile(undefined, setText, setName);
    expect(setText).not.toHaveBeenCalled();
    await loadRuleFile(new File(['example.com\n*.example.com'], 'scope.txt'), setText, setName);
    expect(setText).toHaveBeenCalledWith('example.com\n*.example.com');
    expect(setName).toHaveBeenCalledWith('scope.txt');
  });
});

describe('parseCustomHeaders', () => {
  it('parses Name: value lines and skips comments, blanks and malformed lines', () => {
    expect(parseCustomHeaders([
      'Authorization: Bearer token:with:colons',
      '# comment',
      '',
      'no-colon-here',
      ': empty-name',
      'X-Empty:',
      '  X-Custom :  spaced value  ',
    ].join('\n'))).toEqual({
      Authorization: 'Bearer token:with:colons',
      'X-Custom': 'spaced value',
    });
    expect(parseCustomHeaders('')).toEqual({});
  });
});

describe('verificationCommands', () => {
  const result = (overrides: Record<string, unknown> = {}) => ({
    url: 'https://example.com/login', finalUrl: '', findings: [], tls: null, ...overrides,
  }) as any;

  it('returns nothing for unparseable or non-HTTP URLs', () => {
    expect(verificationCommands(result({ url: 'not a url' }))).toEqual([]);
    expect(verificationCommands(result({ url: 'ftp://example.com/file' }))).toEqual([]);
  });

  it('returns nothing when there are no findings and no TLS', () => {
    expect(verificationCommands(result())).toEqual([]);
  });

  it('builds header, TLS and DNS commands and strips credentials/query/fragment', () => {
    const commands = verificationCommands(result({
      url: 'https://user:pass@example.com:8443/login?token=secret#frag',
      findings: [
        { id: 'tls-cert', title: 'TLS certificate expires soon' },
        { id: 'spf-missing', title: 'SPF DNS record missing' },
      ],
    }));
    expect(commands.map((c) => c.label)).toEqual([
      'HTTP response headers', 'TLS certificate and negotiation', 'DNS records',
    ]);
    expect(commands[0].command).toContain("'https://example.com:8443/login'");
    expect(commands[0].command).not.toContain('secret');
    expect(commands[0].command).not.toContain('pass');
    expect(commands[1].command).toContain("-connect 'example.com:8443'");
    expect(commands[1].command).toContain("-servername 'example.com'");
    expect(commands[2].command).toContain("dig 'example.com' TXT");
  });

  it('omits SNI for IP hosts and brackets IPv6 connect hosts', () => {
    const ipv4 = verificationCommands(result({
      url: 'https://93.184.216.34/', tls: { version: 'TLS 1.3' },
    }));
    expect(ipv4).toHaveLength(1);
    expect(ipv4[0].command).toContain("-connect '93.184.216.34:443'");
    expect(ipv4[0].command).not.toContain('-servername');

    const ipv6 = verificationCommands(result({
      url: 'http://[2001:db8::1]/', findings: [{ id: 'https-missing', title: 'HTTPS not enforced' }],
    }));
    const tls = ipv6.find((c) => c.label.startsWith('TLS'));
    expect(tls?.command).toContain("-connect '[2001:db8::1]:80'");
    expect(tls?.command).not.toContain('-servername');
    const dns = verificationCommands(result({
      url: 'http://[2001:db8::1]/', findings: [{ id: 'dmarc-missing', title: 'DMARC missing' }],
    }));
    expect(dns.find((c) => c.label === 'DNS records')?.command).toContain("dig '2001:db8::1' A");
  });
});
