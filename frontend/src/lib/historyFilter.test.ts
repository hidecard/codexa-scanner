import { describe, it, expect } from 'vitest';
import {
  areAllVisibleSelected,
  buildBulkHistoryCSV,
  buildBulkHistoryJSON,
  filterAndSortHistoryEntries,
  filterHistoryEntries,
  matchesHistoryQuery,
  parseHistoryEntryMeta,
  selectAllVisibleToggleIds,
  sortHistoryEntries,
  type HistoryEntryLike,
} from './historyFilter';

const entry = (id: number, scanType: string, target: string, result: unknown, createdAt = '2026-12-17T10:00:00Z'): HistoryEntryLike => ({
  id,
  scanType,
  target,
  result: typeof result === 'string' ? result : JSON.stringify(result),
  createdAt,
});

const httpGood = entry(1, 'http', 'https://good.example.com', [
  { url: 'https://good.example.com', grade: 'A+', riskScore: 5, findings: [{ severity: 'info' }] },
]);
const httpBad = entry(2, 'http', 'https://bad.example.com', [
  {
    url: 'https://bad.example.com', grade: 'F', riskScore: 95,
    findings: [{ severity: 'critical' }, { severity: 'high' }, { severity: 'high' }],
  },
  { url: 'https://bad.example.com/login', grade: 'C', riskScore: 55, findings: [{ severity: 'medium' }] },
], '2026-12-18T10:00:00Z');
const portScan = entry(3, 'port', 'bad.example.com', [{ port: 22 }, { port: 443 }], '2026-12-16T10:00:00Z');
const broken = entry(4, 'dns', 'broken.example.com', 'not-json{', '2026-12-19T10:00:00Z');
const all = [httpGood, httpBad, portScan, broken];

describe('parseHistoryEntryMeta', () => {
  it('collects grades, worst grade, max risk, severities and finding count', () => {
    expect(parseHistoryEntryMeta(httpBad)).toEqual({
      grades: ['F', 'C'],
      worstGrade: 'F',
      maxRiskScore: 95,
      severities: ['critical', 'high', 'medium'],
      maxSeverity: 'critical',
      findingCount: 4,
    });
  });

  it('returns empty meta for results without grades/findings and for broken JSON', () => {
    const empty = { grades: [], worstGrade: null, maxRiskScore: null, severities: [], maxSeverity: null, findingCount: 0 };
    expect(parseHistoryEntryMeta(portScan)).toEqual(empty);
    expect(parseHistoryEntryMeta(broken)).toEqual(empty);
  });

  it('finds nested grade/severity values and ignores unknown severities', () => {
    const nested = entry(9, 'tls', 'x.example.com', { audit: { grade: 'b', findings: [{ severity: 'LOW' }, { severity: 'weird' }] } });
    const meta = parseHistoryEntryMeta(nested);
    expect(meta.worstGrade).toBe('B');
    expect(meta.severities).toEqual(['low']);
    expect(meta.findingCount).toBe(1);
  });
});

describe('matchesHistoryQuery / filterHistoryEntries', () => {
  it('matches target and scan type case-insensitively', () => {
    expect(matchesHistoryQuery(httpBad, 'BAD.example')).toBe(true);
    expect(matchesHistoryQuery(portScan, 'port')).toBe(true);
    expect(matchesHistoryQuery(portScan, 'http')).toBe(false);
    expect(matchesHistoryQuery(portScan, '  ')).toBe(true);
  });

  it('filters by text, scan type, grade letter and severity-or-worse', () => {
    expect(filterHistoryEntries(all, { query: 'bad' }).map((e) => e.id)).toEqual([2, 3]);
    expect(filterHistoryEntries(all, { scanType: 'http' }).map((e) => e.id)).toEqual([1, 2]);
    expect(filterHistoryEntries(all, { scanType: 'all' })).toHaveLength(4);
    expect(filterHistoryEntries(all, { grade: 'A' }).map((e) => e.id)).toEqual([1]); // A+ matches A
    expect(filterHistoryEntries(all, { grade: 'C' }).map((e) => e.id)).toEqual([2]);
    expect(filterHistoryEntries(all, { severity: 'high' }).map((e) => e.id)).toEqual([2]);
    expect(filterHistoryEntries(all, { severity: 'info' }).map((e) => e.id)).toEqual([1, 2]);
    expect(filterHistoryEntries(all, { severity: 'critical', scanType: 'port' })).toEqual([]);
    expect(filterHistoryEntries(all, {})).toHaveLength(4);
  });
});

describe('sortHistoryEntries', () => {
  it('sorts newest/oldest by date with id tie-break and does not mutate input', () => {
    const sameDay = entry(5, 'dns', 'a.example.com', {}, '2026-12-17T10:00:00Z');
    const input = [httpGood, httpBad, portScan, sameDay];
    expect(sortHistoryEntries(input, 'newest').map((e) => e.id)).toEqual([2, 5, 1, 3]);
    expect(sortHistoryEntries(input, 'oldest').map((e) => e.id)).toEqual([3, 1, 5, 2]);
    expect(input.map((e) => e.id)).toEqual([1, 2, 3, 5]);
    expect(filterAndSortHistoryEntries(all, { scanType: 'http' }, 'oldest').map((e) => e.id)).toEqual([1, 2]);
  });
});

describe('select-all-visible helpers', () => {
  it('toggles only unselected visible ids, then all visible when fully selected', () => {
    expect(selectAllVisibleToggleIds([99], [1, 2, 3])).toEqual([1, 2, 3]);
    expect(selectAllVisibleToggleIds([99, 2], [1, 2, 3])).toEqual([1, 3]);
    expect(selectAllVisibleToggleIds([99, 1, 2, 3], [1, 2, 3])).toEqual([1, 2, 3]);
    expect(selectAllVisibleToggleIds([1], [])).toEqual([]);
    expect(areAllVisibleSelected([1, 2, 99], [1, 2])).toBe(true);
    expect(areAllVisibleSelected([1], [1, 2])).toBe(false);
    expect(areAllVisibleSelected([1], [])).toBe(false);
  });
});

describe('bulk export builders', () => {
  it('builds one pretty JSON array of the selected entries', () => {
    const parsed = JSON.parse(buildBulkHistoryJSON([httpGood, portScan]));
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({ id: 1, scanType: 'http', target: 'https://good.example.com' });
    expect(buildBulkHistoryJSON([])).toBe('[]');
  });

  it('builds CSV with summary columns, quoting and formula-injection guard', () => {
    const tricky = entry(7, 'http', '=HYPERLINK("https://evil.example","x"),y', [
      { grade: 'D', riskScore: 70, findings: [{ severity: 'high' }] },
    ]);
    const csv = buildBulkHistoryCSV([httpBad, tricky]);
    const lines = csv.trimEnd().split('\r\n');
    expect(lines[0]).toBe('id,scanType,target,createdAt,grades,worstGrade,maxRiskScore,severities,maxSeverity,findingCount,result');
    expect(lines[1]).toContain('2,http,https://bad.example.com,2026-12-18T10:00:00Z,F C,F,95,critical high medium,critical,4,');
    expect(lines[2]).toContain(`"'=HYPERLINK(""https://evil.example"",""x""),y"`);
    expect(lines[2]).toContain(',D,D,70,high,high,1,');
    expect(buildBulkHistoryCSV([]).trimEnd().split('\r\n')).toHaveLength(1);
  });
});
