import { describe, it, expect } from 'vitest';
import {
  SEVERITY_FILTERS,
  applySeverityFilterToResults,
  countFindingsBySeverity,
  filterFindingsBySeverity,
  normalizeSeverity,
  severityFilterLabel,
} from './severityFilter';

const findings = [
  { id: 'a', severity: 'critical' },
  { id: 'b', severity: 'HIGH' },
  { id: 'c', severity: ' medium ' },
  { id: 'd', severity: 'low' },
  { id: 'e', severity: 'info' },
  { id: 'f', severity: 'review' },
  { id: 'g', severity: '' },
  { id: 'h' },
];

describe('normalizeSeverity', () => {
  it('normalises case, whitespace and aliases', () => {
    expect(normalizeSeverity('CRITICAL')).toBe('critical');
    expect(normalizeSeverity(' High ')).toBe('high');
    expect(normalizeSeverity('moderate')).toBe('medium');
    expect(normalizeSeverity('med')).toBe('medium');
    expect(normalizeSeverity('informational')).toBe('info');
  });

  it('treats unknown, empty and non-string severities as info', () => {
    expect(normalizeSeverity('review')).toBe('info');
    expect(normalizeSeverity('')).toBe('info');
    expect(normalizeSeverity(undefined)).toBe('info');
    expect(normalizeSeverity(null)).toBe('info');
    expect(normalizeSeverity(9)).toBe('info');
  });
});

describe('countFindingsBySeverity', () => {
  it('counts every chip including the All total', () => {
    expect(countFindingsBySeverity(findings)).toEqual({
      all: 8, critical: 1, high: 1, medium: 1, low: 1, info: 4,
    });
  });

  it('handles empty, null and undefined lists', () => {
    const zero = { all: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    expect(countFindingsBySeverity([])).toEqual(zero);
    expect(countFindingsBySeverity(null)).toEqual(zero);
    expect(countFindingsBySeverity(undefined)).toEqual(zero);
  });
});

describe('filterFindingsBySeverity', () => {
  it('returns everything for All without mutating the input', () => {
    const out = filterFindingsBySeverity(findings, 'all');
    expect(out.map((f) => f.id)).toEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']);
    expect(out).not.toBe(findings);
  });

  it('keeps only the selected severity, unknown severities under Info', () => {
    expect(filterFindingsBySeverity(findings, 'critical').map((f) => f.id)).toEqual(['a']);
    expect(filterFindingsBySeverity(findings, 'high').map((f) => f.id)).toEqual(['b']);
    expect(filterFindingsBySeverity(findings, 'info').map((f) => f.id)).toEqual(['e', 'f', 'g', 'h']);
  });

  it('handles null and undefined lists', () => {
    expect(filterFindingsBySeverity(null, 'high')).toEqual([]);
    expect(filterFindingsBySeverity(undefined, 'all')).toEqual([]);
  });
});

describe('applySeverityFilterToResults (report export)', () => {
  const results = [
    { url: 'https://example.com', findings: [{ id: 'a', severity: 'critical' }, { id: 'b', severity: 'low' }] },
    { url: 'https://example.com/login', findings: [{ id: 'c', severity: 'low' }] },
    { url: 'https://example.com/no-findings' },
  ] as any[];

  it('filters findings inside copies and never mutates the originals', () => {
    const out = applySeverityFilterToResults(results, 'critical');
    expect(out[0].findings.map((f: any) => f.id)).toEqual(['a']);
    expect(out[1].findings).toEqual([]);
    expect(out[2]).toEqual({ url: 'https://example.com/no-findings' });
    expect(out[0]).not.toBe(results[0]);
    expect(results[0].findings).toHaveLength(2);
  });

  it('keeps all findings for the All filter and handles empty input', () => {
    const out = applySeverityFilterToResults(results, 'all');
    expect(out[0].findings).toHaveLength(2);
    expect(out[1].findings).toHaveLength(1);
    expect(applySeverityFilterToResults(null, 'high')).toEqual([]);
    expect(applySeverityFilterToResults(undefined, 'high')).toEqual([]);
  });
});

describe('severityFilterLabel', () => {
  it('orders chips All, Critical, High, Medium, Low, Info', () => {
    expect([...SEVERITY_FILTERS]).toEqual(['all', 'critical', 'high', 'medium', 'low', 'info']);
  });

  it('labels every chip in English and Myanmar', () => {
    expect(SEVERITY_FILTERS.map((f) => severityFilterLabel(f, 'en'))).toEqual([
      'All', 'Critical', 'High', 'Medium', 'Low', 'Info',
    ]);
    const my = SEVERITY_FILTERS.map((f) => severityFilterLabel(f, 'my'));
    expect(my[0]).toBe('အားလုံး');
    expect(new Set(my).size).toBe(my.length);
    expect(my.every((label) => label.length > 0)).toBe(true);
  });
});
