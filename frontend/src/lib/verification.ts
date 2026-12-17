import { main } from '../../wailsjs/go/models';

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function verificationCommands(result: main.BulkHeaderResult): { label: string; command: string }[] {
  let parsed: URL;
  try {
    parsed = new URL(result.finalUrl || result.url);
  } catch {
    return [];
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return [];
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  // Do not copy credentials or potentially sensitive query/fragment values into a terminal.
  parsed.username = '';
  parsed.password = '';
  parsed.search = '';
  parsed.hash = '';
  const safeURL = parsed.toString();
  const signals = (result.findings || []).map((finding) => `${finding.id} ${finding.title}`).join(' ').toLowerCase();
  const commands: { label: string; command: string }[] = [];
  if (result.findings?.length) {
    commands.push({ label: 'HTTP response headers', command: `curl -sS -I --max-time 10 -- ${shellQuote(safeURL)}` });
  }
  if (/tls|certificate|cipher|https/.test(signals) || result.tls) {
    const connectHost = host.includes(':') ? `[${host}]` : host;
    const serverName = host.includes(':') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ? '' : `-servername ${shellQuote(host)} `;
    commands.push({ label: 'TLS certificate and negotiation', command: `openssl s_client -connect ${shellQuote(`${connectHost}:${port}`)} ${serverName}-brief </dev/null` });
  }
  if (/dns|spf|dmarc|dkim|cname|subdomain/.test(signals)) {
    commands.push({ label: 'DNS records', command: `dig ${shellQuote(host)} A +noall +answer && dig ${shellQuote(host)} TXT +noall +answer` });
  }
  return commands;
}

