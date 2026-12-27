import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { HistoryTab } from './HistoryTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  ExportJSON: vi.fn(),
  ExportPDF: vi.fn(),
  ExportText: vi.fn(),
}));

const entry = (id: number, scanType: string, target: string, result: unknown, createdAt: string) => ({
  id, scanType, target,
  result: typeof result === 'string' ? result : JSON.stringify(result),
  createdAt,
}) as any;

const entries = [
  entry(1, 'http', 'https://good.example.com', [{ grade: 'A', riskScore: 5, findings: [{ severity: 'info' }] }], '2026-12-17T10:00:00Z'),
  entry(2, 'http', 'https://bad.example.com', [{ grade: 'F', riskScore: 95, findings: [{ severity: 'critical' }, { severity: 'high' }] }], '2026-12-18T10:00:00Z'),
  entry(3, 'port', 'bad.example.com', [{ port: 22 }], '2026-12-16T10:00:00Z'),
];

function makeProps(overrides: Record<string, unknown> = {}) {
  return {
    activeTab: 'history', exportEngagementReport: vi.fn(),
    formatHistoryResult: vi.fn((r: string) => `formatted:${r}`),
    handleClearHistory: vi.fn(), handleDeleteHistoryEntry: vi.fn(),
    historyEntries: entries, historyError: '', historySearch: '', historyTarget: '',
    historyTypeFilter: 'all', isHistoryBusy: false, portDiff: null,
    refreshHistory: vi.fn(), runSnapshotCompare: vi.fn(), runWebAuditDiff: vi.fn(),
    selectedHistoryEntries: [], selectedHistoryIds: [],
    setHistorySearch: vi.fn(), setHistoryTarget: vi.fn(), setHistoryTypeFilter: vi.fn(),
    snapshotDiff: null, toggleHistorySelection: vi.fn(), webAuditDiff: null,
    ...overrides,
  } as any;
}

beforeEach(() => vi.clearAllMocks());

describe('HistoryTab search/filter/sort', () => {
  it('shows grade/severity chips and a showing count, newest first by default', () => {
    render(<HistoryTab {...makeProps()} />);
    expect(screen.getByText(/Showing 3 of 3 loaded/)).toBeInTheDocument();
    expect(screen.getByText(/Grade F · Risk 95\/100/)).toBeInTheDocument();
    expect(screen.getByText(/critical · 2 findings/)).toBeInTheDocument();
    const boxes = screen.getAllByLabelText(/for engagement report/i);
    expect(boxes[0]).toHaveAccessibleName(/bad\.example\.com/); // newest (Dec 18) first
  });

  it('filters instantly by search text across target and type', () => {
    const { rerender } = render(<HistoryTab {...makeProps({ historySearch: 'good' })} />);
    expect(screen.getByText(/Showing 1 of 3 loaded/)).toBeInTheDocument();
    expect(screen.queryByText(/Grade F/)).not.toBeInTheDocument();
    rerender(<HistoryTab {...makeProps({ historySearch: 'port' })} />);
    expect(screen.getByText(/Showing 1 of 3 loaded/)).toBeInTheDocument();
    expect(screen.getByLabelText(/Select bad\.example\.com for engagement report/)).toBeInTheDocument();
  });

  it('filters by grade and severity-or-worse, and sorts oldest first', () => {
    render(<HistoryTab {...makeProps()} />);
    fireEvent.change(screen.getByLabelText(/grade filter/i), { target: { value: 'F' } });
    expect(screen.getByText(/Showing 1 of 3 loaded/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/grade filter/i), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText(/severity filter/i), { target: { value: 'high' } });
    expect(screen.getByText(/Showing 1 of 3 loaded/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/severity filter/i), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText(/sort history by date/i), { target: { value: 'oldest' } });
    const boxes = screen.getAllByLabelText(/for engagement report/i);
    expect(boxes[0]).toHaveAccessibleName('Select bad.example.com for engagement report'); // port scan, Dec 16
  });

  it('shows the empty state when filters hide everything and clears filters', () => {
    const props = makeProps({ historySearch: 'no-such-target' });
    render(<HistoryTab {...props} />);
    expect(screen.getByText(/No history records match/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /clear filters/i }));
    expect(props.setHistorySearch).toHaveBeenCalledWith('');
    expect(props.setHistoryTypeFilter).toHaveBeenCalledWith('all');
  });
});

describe('HistoryTab bulk export', () => {
  it('select-all-visible toggles only the visible unselected entries', () => {
    const props = makeProps({ historySearch: 'bad', selectedHistoryIds: [2] });
    render(<HistoryTab {...props} />);
    const selectAll = screen.getByLabelText(/select all visible/i);
    expect(selectAll).not.toBeChecked();
    fireEvent.click(selectAll);
    expect(props.toggleHistorySelection).toHaveBeenCalledTimes(1);
    expect(props.toggleHistorySelection).toHaveBeenCalledWith(3);
  });

  it('select-all-visible deselects visible entries when all are selected', () => {
    const props = makeProps({ selectedHistoryIds: [1, 2, 3, 99] });
    render(<HistoryTab {...props} />);
    const selectAll = screen.getByLabelText(/select all visible/i);
    expect(selectAll).toBeChecked();
    fireEvent.click(selectAll);
    expect(props.toggleHistorySelection.mock.calls.map((c: any[]) => c[0]).sort()).toEqual([1, 2, 3]);
  });

  it('exports selected entries as one JSON and one CSV via existing bindings', () => {
    const selected = [entries[1], entries[2]];
    render(<HistoryTab {...makeProps({ selectedHistoryEntries: selected, selectedHistoryIds: [2, 3] })} />);
    fireEvent.click(screen.getByRole('button', { name: /export selected json \(2\)/i }));
    expect(Api.ExportJSON).toHaveBeenCalledWith('scan_history_selected.json', JSON.stringify(selected, null, 2));
    fireEvent.click(screen.getByRole('button', { name: /export selected csv \(2\)/i }));
    const [filename, csv, label, pattern] = (Api.ExportText as any).mock.calls[0];
    expect(filename).toBe('scan_history_selected.csv');
    expect(label).toBe('CSV Files (*.csv)');
    expect(pattern).toBe('*.csv');
    expect(csv).toContain('id,scanType,target,createdAt,grades,worstGrade,maxRiskScore,severities,maxSeverity,findingCount,result');
    expect(csv).toContain('2,http,https://bad.example.com');
    expect(csv).toContain('3,port,bad.example.com');
  });

  it('disables bulk export and select-all with nothing selected/visible', () => {
    render(<HistoryTab {...makeProps({ historyEntries: [] })} />);
    expect(screen.getByRole('button', { name: /export selected json \(0\)/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /export selected csv \(0\)/i })).toBeDisabled();
    expect(screen.getByLabelText(/select all visible/i)).toBeDisabled();
  });
});
