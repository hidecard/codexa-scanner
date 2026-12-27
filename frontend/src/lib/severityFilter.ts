import type { GuideLang } from './nav';

/**
 * Severity filtering shared by every findings list (FindingDrawer related
 * findings today; the Web Audit findings list and its report exports can
 * reuse the same helpers so counts and filtering never drift apart).
 *
 * Severities in the wild are not perfectly normalised: the Go scanner emits
 * lowercase ('critical' … 'info'), CVE data arrives uppercase, and guide /
 * history data can carry placeholders such as 'review' or ''. Anything we do
 * not recognise counts as 'info' — the same rule DashboardTab already uses —
 * so an unknown finding stays visible under All and Info instead of
 * silently disappearing from every filtered view.
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SeverityFilter = 'all' | Severity;

export interface SeverityLike {
  severity?: string | null;
}

/** Chip order: All first, then most to least severe. */
export const SEVERITY_FILTERS: readonly SeverityFilter[] = [
  'all',
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

export const SEVERITY_LABELS: Record<SeverityFilter, Record<GuideLang, string>> = {
  all: { en: 'All', my: 'အားလုံး' },
  critical: { en: 'Critical', my: 'အလွန်ပြင်းထန်' },
  high: { en: 'High', my: 'ပြင်းထန်' },
  medium: { en: 'Medium', my: 'အလယ်အလတ်' },
  low: { en: 'Low', my: 'နိမ့်' },
  info: { en: 'Info', my: 'အချက်အလက်' },
};

export function severityFilterLabel(filter: SeverityFilter, lang: GuideLang): string {
  return SEVERITY_LABELS[filter][lang] || SEVERITY_LABELS[filter].en;
}

const SEVERITY_ALIASES: Record<string, Severity> = {
  critical: 'critical',
  crit: 'critical',
  high: 'high',
  medium: 'medium',
  med: 'medium',
  moderate: 'medium',
  low: 'low',
  info: 'info',
  informational: 'info',
};

export function normalizeSeverity(value: unknown): Severity {
  if (typeof value !== 'string') return 'info';
  return SEVERITY_ALIASES[value.trim().toLowerCase()] ?? 'info';
}

/** Counts per chip, including `all` (the unfiltered total). */
export function countFindingsBySeverity(
  findings: readonly SeverityLike[] | null | undefined,
): Record<SeverityFilter, number> {
  const counts: Record<SeverityFilter, number> = {
    all: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const finding of findings ?? []) {
    counts.all += 1;
    counts[normalizeSeverity(finding?.severity)] += 1;
  }
  return counts;
}

export function filterFindingsBySeverity<T extends SeverityLike>(
  findings: readonly T[] | null | undefined,
  filter: SeverityFilter,
): T[] {
  const list = findings ?? [];
  if (filter === 'all') return [...list];
  return list.filter((finding) => normalizeSeverity(finding?.severity) === filter);
}

/**
 * Report-export helper: returns copies of scan results whose `findings`
 * are reduced to the selected severity, so an export (JSON / HTML /
 * Markdown / PDF) can honour the on-screen filter. The input results and
 * their finding arrays are never mutated; results without a findings
 * array are passed through as shallow copies.
 */
export function applySeverityFilterToResults<
  F extends SeverityLike,
  R extends { findings?: readonly F[] | null },
>(results: readonly R[] | null | undefined, filter: SeverityFilter): R[] {
  return (results ?? []).map((result) => {
    if (!result || !Array.isArray(result.findings)) return { ...result };
    return { ...result, findings: filterFindingsBySeverity(result.findings, filter) };
  });
}
