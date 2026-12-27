// Client-side search/filter/sort and bulk export for loaded history entries.
// The backend SearchScanHistory already filters by scan type and target text
// (latest 50); these helpers add instant target/type text matching plus
// grade/severity filtering parsed from the stored result JSON, so no new
// Wails bindings are needed.

export interface HistoryEntryLike {
  id: number;
  scanType: string;
  target: string;
  result: string;
  createdAt: unknown;
}

export type HistoryGradeFilter = 'all' | 'A' | 'B' | 'C' | 'D' | 'F';
export type HistorySeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
export type HistorySortOrder = 'newest' | 'oldest';

export interface HistoryFilter {
  query?: string;
  scanType?: string; // 'all' or a scan type such as 'port' / 'http'
  grade?: HistoryGradeFilter;
  severity?: HistorySeverityFilter;
}

export interface HistoryEntryMeta {
  /** Distinct grades found in the result, worst first (e.g. ['F', 'C']). */
  grades: string[];
  worstGrade: string | null;
  /** Highest riskScore found in the result, or null when none is stored. */
  maxRiskScore: number | null;
  /** Distinct finding severities found, most severe first. */
  severities: string[];
  maxSeverity: string | null;
  findingCount: number;
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const GRADE_RANK: Record<string, number> = { A: 1, B: 2, C: 3, D: 4, E: 5, F: 6 };

// Stored results can be large; bound the walk so filtering stays instant.
const MAX_NODES = 5000;
const MAX_DEPTH = 8;

export function severityRank(severity: string): number {
  return SEVERITY_RANK[severity.trim().toLowerCase()] ?? 0;
}

/** Parse grade / risk / severity facts out of a stored result JSON string. */
export function parseHistoryEntryMeta(entry: Pick<HistoryEntryLike, 'result'>): HistoryEntryMeta {
  const grades = new Set<string>();
  const severities = new Set<string>();
  let maxRiskScore: number | null = null;
  let findingCount = 0;

  let parsed: unknown;
  try {
    parsed = JSON.parse(entry.result);
  } catch {
    return { grades: [], worstGrade: null, maxRiskScore: null, severities: [], maxSeverity: null, findingCount: 0 };
  }

  let nodes = 0;
  const walk = (value: unknown, depth: number): void => {
    if (value === null || typeof value !== 'object' || depth > MAX_DEPTH || nodes >= MAX_NODES) return;
    nodes += 1;
    if (Array.isArray(value)) {
      for (const item of value) walk(item, depth + 1);
      return;
    }
    const record = value as Record<string, unknown>;
    if (typeof record.grade === 'string' && record.grade.trim()) {
      grades.add(record.grade.trim().toUpperCase());
    }
    if (typeof record.severity === 'string' && severityRank(record.severity) > 0) {
      severities.add(record.severity.trim().toLowerCase());
      findingCount += 1;
    }
    if (typeof record.riskScore === 'number' && Number.isFinite(record.riskScore)) {
      maxRiskScore = maxRiskScore === null ? record.riskScore : Math.max(maxRiskScore, record.riskScore);
    }
    for (const child of Object.values(record)) walk(child, depth + 1);
  };
  walk(parsed, 0);

  const sortedGrades = [...grades].sort(
    (a, b) => (GRADE_RANK[b[0]] ?? 0) - (GRADE_RANK[a[0]] ?? 0) || a.localeCompare(b),
  );
  const sortedSeverities = [...severities].sort((a, b) => severityRank(b) - severityRank(a));
  return {
    grades: sortedGrades,
    worstGrade: sortedGrades[0] ?? null,
    maxRiskScore,
    severities: sortedSeverities,
    maxSeverity: sortedSeverities[0] ?? null,
    findingCount,
  };
}

/** Instant text match across target and scan type (case-insensitive). */
export function matchesHistoryQuery(entry: Pick<HistoryEntryLike, 'target' | 'scanType'>, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return entry.target.toLowerCase().includes(needle) || entry.scanType.toLowerCase().includes(needle);
}

export function filterHistoryEntries<T extends HistoryEntryLike>(entries: T[], filter: HistoryFilter): T[] {
  const query = filter.query ?? '';
  const scanType = (filter.scanType ?? 'all').toLowerCase();
  const grade = filter.grade ?? 'all';
  const severity = filter.severity ?? 'all';
  const needsMeta = grade !== 'all' || severity !== 'all';

  return entries.filter((entry) => {
    if (scanType !== 'all' && entry.scanType.toLowerCase() !== scanType) return false;
    if (!matchesHistoryQuery(entry, query)) return false;
    if (!needsMeta) return true;
    const meta = parseHistoryEntryMeta(entry);
    // Grade filter matches the letter, so 'A' also matches 'A+' / 'A-'.
    if (grade !== 'all' && !meta.grades.some((g) => g[0] === grade)) return false;
    // Severity filter means "this severity or worse" (e.g. High+).
    if (severity !== 'all' && severityRank(meta.maxSeverity ?? '') < severityRank(severity)) return false;
    return true;
  });
}

function createdAtMillis(entry: HistoryEntryLike): number {
  const millis = new Date(entry.createdAt as string).getTime();
  return Number.isFinite(millis) ? millis : 0;
}

/** Stable date sort; ties (and unparseable dates) fall back to entry id. */
export function sortHistoryEntries<T extends HistoryEntryLike>(entries: T[], order: HistorySortOrder): T[] {
  const direction = order === 'oldest' ? 1 : -1;
  return [...entries].sort((a, b) => {
    const byDate = createdAtMillis(a) - createdAtMillis(b);
    if (byDate !== 0) return byDate * direction;
    return (a.id - b.id) * direction;
  });
}

export function filterAndSortHistoryEntries<T extends HistoryEntryLike>(
  entries: T[],
  filter: HistoryFilter,
  order: HistorySortOrder,
): T[] {
  return sortHistoryEntries(filterHistoryEntries(entries, filter), order);
}

/**
 * Ids that must be toggled to select every visible entry, or — when every
 * visible entry is already selected — to deselect the visible ones.
 * Selections outside the visible set are left untouched.
 */
export function selectAllVisibleToggleIds(selectedIds: number[], visibleIds: number[]): number[] {
  const selected = new Set(selectedIds);
  const unselectedVisible = visibleIds.filter((id) => !selected.has(id));
  return unselectedVisible.length > 0 ? unselectedVisible : [...visibleIds];
}

export function areAllVisibleSelected(selectedIds: number[], visibleIds: number[]): boolean {
  if (visibleIds.length === 0) return false;
  const selected = new Set(selectedIds);
  return visibleIds.every((id) => selected.has(id));
}

/** One JSON document holding every selected entry (same shape as Export History JSON). */
export function buildBulkHistoryJSON(entries: HistoryEntryLike[]): string {
  return JSON.stringify(entries, null, 2);
}

function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  // Neutralize spreadsheet formula injection from scanned targets/results.
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/** One CSV row per selected entry, with parsed grade/severity summary columns. */
export function buildBulkHistoryCSV(entries: HistoryEntryLike[]): string {
  const header = ['id', 'scanType', 'target', 'createdAt', 'grades', 'worstGrade', 'maxRiskScore', 'severities', 'maxSeverity', 'findingCount', 'result'];
  const rows = entries.map((entry) => {
    const meta = parseHistoryEntryMeta(entry);
    const createdAt = entry.createdAt instanceof Date ? entry.createdAt.toISOString() : String(entry.createdAt ?? '');
    return [
      entry.id,
      entry.scanType,
      entry.target,
      createdAt,
      meta.grades.join(' '),
      meta.worstGrade ?? '',
      meta.maxRiskScore ?? '',
      meta.severities.join(' '),
      meta.maxSeverity ?? '',
      meta.findingCount,
      entry.result,
    ].map(csvCell).join(',');
  });
  return [header.join(','), ...rows].join('\r\n') + '\r\n';
}
