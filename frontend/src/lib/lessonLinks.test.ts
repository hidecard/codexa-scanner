import { describe, expect, it } from 'vitest';
import kb from '../../../knowledge/remediation.json';
import { LESSON_LINKS, lessonLinkForFinding } from './lessonLinks';

describe('AtuThin lesson links', () => {
  it('every mapped URL is a well-formed https atuthin.com URL with bilingual title', () => {
    const entries = Object.entries(LESSON_LINKS);
    expect(entries.length).toBeGreaterThan(0);
    for (const [id, link] of entries) {
      const url = new URL(link.url);
      expect(url.protocol, id).toBe('https:');
      expect(url.hostname, id).toBe('www.atuthin.com');
      expect(url.pathname.endsWith('/'), id).toBe(true);
      expect(url.search, id).toBe('');
      expect(link.title.en.trim().length, id).toBeGreaterThan(0);
      expect(link.title.my.trim().length, id).toBeGreaterThan(0);
    }
  });

  it('covers every finding ID in the embedded remediation knowledge base', () => {
    const ids: string[] = kb.entries.map((e: any) => e.id);
    expect(ids.length).toBeGreaterThan(0);
    for (const id of ids) {
      expect(lessonLinkForFinding(id), id).not.toBeNull();
    }
    // No stale mapping keys that the KB no longer knows about.
    for (const id of Object.keys(LESSON_LINKS)) {
      expect(ids, id).toContain(id);
    }
  });

  it('resolves known finding IDs to their lesson', () => {
    expect(lessonLinkForFinding('hsts-missing')?.url).toBe('https://www.atuthin.com/apisecurity/08-10/');
    expect(lessonLinkForFinding('csp-missing')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/05-10/');
    expect(lessonLinkForFinding('jwt-alg-none')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/03-01/');
    expect(lessonLinkForFinding('tls-untrusted')?.url).toBe('https://www.atuthin.com/cryptography/06-05/');
    // v1.7.0 playbook additions reuse verified lessons.
    expect(lessonLinkForFinding('tls-weak-protocol-or-cipher')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/01-08/');
    expect(lessonLinkForFinding('directory-listing-enabled')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/06-02/');
    expect(lessonLinkForFinding('verbose-error-stack-trace')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/06-01/');
    expect(lessonLinkForFinding('attack-surface-third-party-scripts')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/05-10/');
    expect(lessonLinkForFinding('dns-spf-missing')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/');
    expect(lessonLinkForFinding('dns-dmarc-missing')?.url).toBe('https://www.atuthin.com/webapplicationsecurity/');
  });

  it('resolves suffixed scan-time IDs by prefix, exact match winning', () => {
    expect(lessonLinkForFinding('client-secret-pattern-aws-key')?.url)
      .toBe('https://www.atuthin.com/webapplicationsecurity/09-05/');
    expect(lessonLinkForFinding('cookie-secure-missing-sessionid')?.url)
      .toBe('https://www.atuthin.com/webapplicationsecurity/02-08/');
    // Exact db-error entries keep their specific lesson over the db-error- prefix.
    expect(lessonLinkForFinding('db-error-mongodb')?.url)
      .toBe('https://www.atuthin.com/webapplicationsecurity/04-05/');
    expect(lessonLinkForFinding('db-error-unknown-engine')?.url)
      .toBe('https://www.atuthin.com/webapplicationsecurity/06-01/');
  });

  it('returns no link for unknown or empty finding IDs', () => {
    expect(lessonLinkForFinding('totally-unknown-finding')).toBeNull();
    expect(lessonLinkForFinding('')).toBeNull();
    expect(lessonLinkForFinding(null)).toBeNull();
    expect(lessonLinkForFinding(undefined)).toBeNull();
  });
});
