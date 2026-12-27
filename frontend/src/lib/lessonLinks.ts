// AtuThin lesson links for playbook / finding-drawer entries.
//
// Every URL below was verified on 2026-12-18 against the live
// (the six v1.7.0 playbook additions reuse these lessons; each reused URL
// was re-verified with a HEAD request returning 200 on 2026-12-27)
// https://www.atuthin.com/sitemap.xml (index of 5 sitemaps, 40,580 URLs)
// and returned HTTP 200 to a HEAD request. Lesson titles are the titles
// shown on the AtuThin course pages (Myanmar) with an English rendering.
// Do not add a link here without verifying it exists the same way —
// an unverified/invented lesson URL must never ship.

export interface LessonLink {
  /** Lesson title, bilingual following the remediation KB pattern. */
  title: { en: string; my: string };
  url: string;
}

const WAS = 'https://www.atuthin.com/webapplicationsecurity';
const API = 'https://www.atuthin.com/apisecurity';
const CRYPTO = 'https://www.atuthin.com/cryptography';

// Verified lessons, keyed by a short local name so several finding IDs can
// share one lesson without duplicating the URL.
const LESSONS = {
  httpsTlsBasics: {
    title: { en: 'HTTPS and TLS basics', my: 'HTTPS နှင့် TLS အခြေခံ' },
    url: `${WAS}/01-08/`,
  },
  hsts: {
    title: { en: 'Using the HSTS header', my: 'HSTS Header အသုံးပြုခြင်း' },
    url: `${API}/08-10/`,
  },
  cspPractical: {
    title: { en: 'Building a CSP in practice — from report-only to nonce-based policy', my: 'CSP လက်တွေ့ တည်ဆောက်ခြင်း — Report-Only မှ Nonce-based Policy သို့' },
    url: `${WAS}/05-10/`,
  },
  clickjacking: {
    title: { en: 'Clickjacking and X-Frame-Options', my: 'Clickjacking နှင့် X-Frame-Options' },
    url: `${WAS}/08-04/`,
  },
  securityHeaders: {
    title: { en: 'Security headers basics', my: 'Security Headers အခြေခံ' },
    url: `${WAS}/05-09/`,
  },
  infoDisclosure: {
    title: { en: 'Error messages and information disclosure', my: 'Error Message နှင့် Information Disclosure' },
    url: `${WAS}/06-01/`,
  },
  cookieFlags: {
    title: { en: 'Cookie security flags — HttpOnly, Secure, SameSite', my: 'Cookie Security Flags — HttpOnly, Secure, SameSite' },
    url: `${WAS}/02-08/`,
  },
  cors: {
    title: { en: 'Configuring CORS correctly', my: 'CORS မှန်ကန်စွာ သတ်မှတ်ခြင်း' },
    url: `${WAS}/06-06/`,
  },
  jwtAdvancedAttacks: {
    title: { en: 'Advanced JWT attacks and defence — alg confusion, kid and refresh-token rotation', my: 'JWT အဆင့်မြင့် တိုက်ခိုက်မှုများနှင့် ကာကွယ်မှု — alg Confusion, kid နှင့် Refresh Token Rotation' },
    url: `${WAS}/03-01/`,
  },
  jwtSafeUse: {
    title: { en: 'Using JWT securely', my: 'JWT လုံခြုံစွာ သုံးခြင်း' },
    url: `${WAS}/02-10/`,
  },
  sqlInjection: {
    title: { en: 'How SQL injection works', my: 'SQL Injection အလုပ်လုပ်ပုံ' },
    url: `${WAS}/03-06/`,
  },
  noSqlInjection: {
    title: { en: 'NoSQL injection', my: 'NoSQL Injection' },
    url: `${WAS}/04-05/`,
  },
  secretInCode: {
    title: { en: 'Never put secrets in code', my: 'Secret ကို Code ထဲတွင် မထည့်ခြင်း' },
    url: `${WAS}/09-05/`,
  },
  endpointInventory: {
    title: { en: 'Managing the endpoint inventory', my: 'Endpoint စာရင်း စီမံခန့်ခွဲမှု' },
    url: `${API}/08-04/`,
  },
  debugMode: {
    title: { en: 'Debug mode and unnecessary features', my: 'Debug Mode နှင့် မလိုအပ်သော Feature များ' },
    url: `${WAS}/06-02/`,
  },
  domXss: {
    title: { en: 'DOM-based XSS and rendering rich text safely — innerHTML, textContent and DOMPurify', my: 'DOM-based XSS နှင့် Rich Text လုံခြုံစွာ ပြသခြင်း — innerHTML, textContent နှင့် DOMPurify' },
    url: `${WAS}/04-02/`,
  },
  xssIntro: {
    title: { en: 'What XSS is — stored, reflected, DOM-based', my: 'XSS ဆိုတာ ဘာလဲ — Stored, Reflected, DOM-based' },
    url: `${WAS}/03-10/`,
  },
  letsEncrypt: {
    title: { en: "Let's Encrypt and free certificates", my: "Let's Encrypt နှင့် အခမဲ့ Certificate" },
    url: `${CRYPTO}/07-05/`,
  },
  tlsErrors: {
    title: { en: 'TLS errors and how to check them', my: 'TLS အမှားများ နှင့် စစ်ဆေးနည်း' },
    url: `${CRYPTO}/07-06/`,
  },
  certValidation: {
    title: { en: 'TLS certificates and certificate validation', my: 'TLS Certificate နှင့် Certificate Validation' },
    url: `${API}/08-09/`,
  },
  certChainTrust: {
    title: { en: 'Certificate chain and trust', my: 'Certificate Chain နှင့် Trust' },
    url: `${CRYPTO}/06-05/`,
  },
  webAppSecurityCourse: {
    title: { en: 'Web Application Security course', my: 'Web Application Security သင်ခန်းစာများ' },
    url: `${WAS}/`,
  },
} as const satisfies Record<string, LessonLink>;

/** Finding ID (as in knowledge/remediation.json) → verified AtuThin lesson. */
export const LESSON_LINKS: Record<string, LessonLink> = {
  'https-not-enforced': LESSONS.httpsTlsBasics,
  'hsts-missing': LESSONS.hsts,
  'csp-missing': LESSONS.cspPractical,
  'clickjacking-protection-missing': LESSONS.clickjacking,
  'nosniff-missing': LESSONS.securityHeaders,
  'referrer-policy-missing': LESSONS.securityHeaders,
  'permissions-policy-missing': LESSONS.securityHeaders,
  'mixed-content-reference': LESSONS.httpsTlsBasics,
  'technology-disclosure': LESSONS.infoDisclosure,
  'cookie-secure-missing': LESSONS.cookieFlags,
  'cookie-httponly-missing': LESSONS.cookieFlags,
  'cookie-samesite-missing': LESSONS.cookieFlags,
  'csp-script-unsafe-inline': LESSONS.cspPractical,
  'csp-script-unsafe-eval': LESSONS.cspPractical,
  'csp-script-wildcard-source': LESSONS.cspPractical,
  'csp-default-src-missing': LESSONS.cspPractical,
  'csp-object-src-missing': LESSONS.cspPractical,
  'csp-base-uri-missing': LESSONS.cspPractical,
  'cors-wildcard-origin': LESSONS.cors,
  'cors-wildcard-credentials': LESSONS.cors,
  'cors-origin-reflection': LESSONS.cors,
  'jwt-alg-none': LESSONS.jwtAdvancedAttacks,
  'jwt-missing-exp': LESSONS.jwtSafeUse,
  'db-error-sql-syntax': LESSONS.sqlInjection,
  'db-error-mysql': LESSONS.infoDisclosure,
  'db-error-postgres': LESSONS.infoDisclosure,
  'db-error-oracle': LESSONS.infoDisclosure,
  'db-error-sqlite': LESSONS.infoDisclosure,
  'db-error-sqlstate': LESSONS.infoDisclosure,
  'db-error-pdo': LESSONS.infoDisclosure,
  'db-error-mongodb': LESSONS.noSqlInjection,
  'client-secret-pattern-': LESSONS.secretInCode,
  'client-endpoint-clues': LESSONS.endpointInventory,
  'source-map-reachable': LESSONS.debugMode,
  'dom-xss-sink-clues': LESSONS.domXss,
  'reflected-parameter-clue': LESSONS.xssIntro,
  'tls-expiring': LESSONS.letsEncrypt,
  'tls-invalid': LESSONS.tlsErrors,
  'tls-hostname': LESSONS.certValidation,
  'tls-untrusted': LESSONS.certChainTrust,
  'security-txt-missing': LESSONS.webAppSecurityCourse,
  'graphql-introspection-enabled': LESSONS.endpointInventory,
  'swagger-spec-exposed': LESSONS.endpointInventory,
  'openapi-spec-exposed': LESSONS.endpointInventory,
  'rate-limit-headers-missing': LESSONS.securityHeaders,
  'cache-control-no-store-missing': LESSONS.securityHeaders,
  'generic-finding': LESSONS.webAppSecurityCourse,
  'tls-weak-protocol-or-cipher': LESSONS.httpsTlsBasics,
  'directory-listing-enabled': LESSONS.debugMode,
  'verbose-error-stack-trace': LESSONS.infoDisclosure,
  'attack-surface-third-party-scripts': LESSONS.cspPractical,
  'dns-spf-missing': LESSONS.webAppSecurityCourse,
  'dns-dmarc-missing': LESSONS.webAppSecurityCourse,
};

// Finding IDs are sometimes suffixed at scan time (e.g.
// "client-secret-pattern-aws-key", "db-error-mysql-1064"); resolve those by
// the same prefixes the remediation guide lookup uses. Longest first so a
// specific prefix wins over a shorter one.
const PREFIX_LINKS: Array<[string, LessonLink]> = [
  ['client-secret-pattern-', LESSONS.secretInCode],
  ['cookie-secure-missing', LESSONS.cookieFlags],
  ['cookie-httponly-missing', LESSONS.cookieFlags],
  ['cookie-samesite-missing', LESSONS.cookieFlags],
  ['db-error-', LESSONS.infoDisclosure],
];

/**
 * Resolve the verified AtuThin lesson for a finding ID, or null when there
 * is no mapped lesson (unknown IDs get no link rather than a guessed one).
 */
export function lessonLinkForFinding(id: string | null | undefined): LessonLink | null {
  if (!id) return null;
  const exact = LESSON_LINKS[id];
  if (exact) return exact;
  for (const [prefix, link] of PREFIX_LINKS) {
    if (id.startsWith(prefix)) return link;
  }
  return null;
}
