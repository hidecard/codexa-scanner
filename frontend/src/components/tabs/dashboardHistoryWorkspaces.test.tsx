import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act, waitFor } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { DashboardTab } from './DashboardTab';
import { HistoryTab } from './HistoryTab';
import { WorkspacesTab } from './WorkspacesTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  StartPortScan: vi.fn(), AnalyzeBulkURLs: vi.fn(), ExportJSON: vi.fn(),
  ExportPDF: vi.fn(), DiffLatestPortScans: vi.fn(), DiffLatestWebAuditScans: vi.fn(),
  GetWorkspaceScans: vi.fn(),
}));

const entry = (id: number, scanType: string, target: string, result: unknown) => ({
  id, scanType, target,
  result: typeof result === 'string' ? result : JSON.stringify(result),
  createdAt: '2026-12-17T10:00:00Z',
}) as any;

beforeEach(() => vi.clearAllMocks());
afterEach(() => vi.useRealTimers());

describe('DashboardTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      findings: [], activeTab: 'dashboard',
      errorMessage: vi.fn((e: unknown, f: string) => (e instanceof Error ? e.message : f)),
      historyEntries: [], historyTarget: '', httpResults: [], isHistoryBusy: false,
      portDiff: null, setHistoryError: vi.fn(), setHistoryTarget: vi.fn(),
      setIsHistoryBusy: vi.fn(), setPortDiff: vi.fn(), setWebAuditDiff: vi.fn(),
      target: 'example.com', ...overrides,
    } as any;
  }

  const history = [
    entry(3, 'http', 'https://example.com', [
      { url: 'https://example.com', riskScore: 80, findings: [{ severity: 'critical' }, { severity: 'high' }, { severity: 'weird' }, {}] },
      { url: 'https://example.com/login', riskScore: 40, findings: [{ severity: 'medium' }, { severity: 'low' }, { severity: 'info' }] },
    ]),
    entry(2, 'port', 'example.com', [{ port: 22 }, { port: 443 }]),
    entry(1, 'dns', 'example.com', { a: ['93.184.216.34'] }),
  ];

  it('summarizes latest port scan, web audit risk and severity breakdown', () => {
    render(<DashboardTab {...makeProps({ historyEntries: history, findings: [{ port: 22 }], httpResults: [{ url: 'https://example.com', technologies: ['nginx'], edgeServices: [] }] })} />);
    expect(screen.getByText('History records')).toBeInTheDocument();
    expect(screen.getByText('Latest 50 loaded from local SQLite')).toBeInTheDocument();
    expect(screen.getByText(/example\.com open ports in snapshot/)).toBeInTheDocument();
    expect(screen.getByText('2 target(s)')).toBeInTheDocument();
    expect(screen.getByText('Avg risk 60/100')).toBeInTheDocument();
    // 7 findings total (unknown severity counts as info).
    expect(screen.getByText('Counts from stored findings')).toBeInTheDocument();
    expect(screen.getByText(/Ports found now:/)).toHaveTextContent('1');
    expect(screen.getByText(/Web Audit results now:/)).toHaveTextContent('1');
    expect(screen.getByText('https://example.com')).toBeInTheDocument();
  });

  it('exports a recent scan entry as JSON', () => {
    render(<DashboardTab {...makeProps({ historyEntries: history })} />);
    fireEvent.click(screen.getAllByRole('button', { name: /^export$/i })[1]);
    expect(Api.ExportJSON).toHaveBeenCalledWith('scan_port_2.json', history[1].result);
  });

  it('shows port diff changes and the no-changes message', () => {
    const { rerender } = render(<DashboardTab {...makeProps({ historyEntries: history, portDiff: { target: 'example.com', newPorts: [8080], removedPorts: [21] } })} />);
    expect(screen.getByText(/Latest port diff · example\.com/)).toBeInTheDocument();
    expect(screen.getByText('New 8080')).toBeInTheDocument();
    expect(screen.getByText('Closed 21')).toBeInTheDocument();
    rerender(<DashboardTab {...makeProps({ historyEntries: history, portDiff: { target: 'example.com', newPorts: [], removedPorts: [] } })} />);
    expect(screen.getByText(/No port changes for example\.com/)).toBeInTheDocument();
  });

  it('handles unreadable stored results without crashing', () => {
    const broken = [entry(2, 'http', 'https://x.example.com', 'not-json{'), entry(1, 'port', 'x.example.com', 'also-not-json')];
    render(<DashboardTab {...makeProps({ historyEntries: broken })} />);
    expect(screen.getByText(/result unreadable/)).toBeInTheDocument();
    expect(screen.getByText('Result unreadable')).toBeInTheDocument();
    expect(screen.getByText('n/a')).toBeInTheDocument();
  });

  it('shows empty-state copy with no history', () => {
    render(<DashboardTab {...makeProps()} />);
    expect(screen.getByText('No local records loaded')).toBeInTheDocument();
    expect(screen.getByText('No port scan saved yet')).toBeInTheDocument();
    expect(screen.getByText('No Web Audit saved yet')).toBeInTheDocument();
    expect(screen.getByText('No saved Web Audit findings to chart yet.')).toBeInTheDocument();
    expect(screen.getByText('No recent scan records.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /re-scan & compare/i })).toBeDisabled();
  });

  it('re-scans port + web targets then loads diffs after the wait', async () => {
    vi.useFakeTimers();
    (Api.StartPortScan as any).mockResolvedValue(undefined);
    (Api.AnalyzeBulkURLs as any).mockResolvedValue([]);
    (Api.DiffLatestPortScans as any).mockResolvedValue({ target: 'example.com', newPorts: [443], removedPorts: [] });
    (Api.DiffLatestWebAuditScans as any).mockResolvedValue({ target: 'example.com', urlDiffs: [] });
    const entries = [
      entry(2, 'http', 'example.com', [{ url: 'https://example.com' }]),
      entry(1, 'port', 'example.com', [{ port: 22 }, { port: 443 }]),
    ];
    const props = makeProps({ historyEntries: entries, historyTarget: 'example.com' });
    render(<DashboardTab {...props} />);
    fireEvent.change(screen.getByLabelText(/re-scan target/i), { target: { value: 'other.com' } });
    expect(props.setHistoryTarget).toHaveBeenCalledWith('other.com');
    fireEvent.click(screen.getByRole('button', { name: /re-scan & compare/i }));
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(Api.StartPortScan).toHaveBeenCalledWith('example.com', 22, 443, 200, 800, true);
    expect(Api.AnalyzeBulkURLs).toHaveBeenCalledWith('https://example.com', 10, true, 0, 0, 0, '', 10, {}, '', '', '', expect.anything());
    expect(props.setPortDiff).toHaveBeenCalledWith({ target: 'example.com', newPorts: [443], removedPorts: [] });
    expect(props.setWebAuditDiff).toHaveBeenCalled();
    expect(props.setIsHistoryBusy).toHaveBeenCalledWith(true);
    expect(props.setIsHistoryBusy).toHaveBeenLastCalledWith(false);
  });

  it('shows busy label while re-scanning', () => {
    render(<DashboardTab {...makeProps({ historyTarget: 'example.com', isHistoryBusy: true })} />);
    expect(screen.getByRole('button', { name: /re-scanning/i })).toBeDisabled();
  });
});

describe('HistoryTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'history', exportEngagementReport: vi.fn(),
      formatHistoryResult: vi.fn((r: string) => `formatted:${r}`),
      handleClearHistory: vi.fn(), handleDeleteHistoryEntry: vi.fn(),
      historyEntries: [], historyError: '', historySearch: '', historyTarget: '',
      historyTypeFilter: 'all', isHistoryBusy: false, portDiff: null,
      refreshHistory: vi.fn(), runSnapshotCompare: vi.fn(), runWebAuditDiff: vi.fn(),
      selectedHistoryEntries: [], selectedHistoryIds: [],
      setHistorySearch: vi.fn(), setHistoryTarget: vi.fn(), setHistoryTypeFilter: vi.fn(),
      snapshotDiff: null, toggleHistorySelection: vi.fn(), webAuditDiff: null,
      ...overrides,
    } as any;
  }

  const entries = [entry(2, 'port', 'example.com', [{ port: 443 }]), entry(1, 'http', 'https://example.com', [])];

  it('wires search, filter, target and all action buttons', () => {
    const props = makeProps({
      historyEntries: entries, historyTarget: 'example.com',
      selectedHistoryEntries: entries, selectedHistoryIds: [2, 1],
      historyError: 'db locked',
    });
    const { container } = render(<HistoryTab {...props} />);
    expect(screen.getByRole('alert')).toHaveTextContent('db locked');
    fireEvent.change(screen.getByPlaceholderText(/search target/i), { target: { value: 'example' } });
    expect(props.setHistorySearch).toHaveBeenCalledWith('example');
    fireEvent.change(container.querySelector('select')!, { target: { value: 'port' } });
    expect(props.setHistoryTypeFilter).toHaveBeenCalledWith('port');
    fireEvent.change(screen.getByPlaceholderText(/target for port diff/i), { target: { value: 'other.com' } });
    expect(props.setHistoryTarget).toHaveBeenCalledWith('other.com');

    fireEvent.click(screen.getByRole('button', { name: /refresh \/ search/i }));
    expect(props.refreshHistory).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /compare selected snapshots \(2\/2\)/i }));
    expect(props.runSnapshotCompare).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /compare web audit diff/i }));
    expect(props.runWebAuditDiff).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /export history json/i }));
    expect(Api.ExportJSON).toHaveBeenCalledWith('scan_history.json', JSON.stringify(entries));
    fireEvent.click(screen.getByRole('button', { name: /export history pdf/i }));
    expect(Api.ExportPDF).toHaveBeenCalledWith('scan_history.pdf', JSON.stringify(entries));
    fireEvent.click(screen.getByRole('button', { name: /engagement json \(2\)/i }));
    expect(props.exportEngagementReport).toHaveBeenCalledWith('json');
    fireEvent.click(screen.getByRole('button', { name: /engagement pdf \(2\)/i }));
    expect(props.exportEngagementReport).toHaveBeenCalledWith('pdf');
    fireEvent.click(screen.getByRole('button', { name: /clear all history/i }));
    expect(props.handleClearHistory).toHaveBeenCalled();
  });

  it('renders entries with selection, export, delete and formatted result', () => {
    const props = makeProps({ historyEntries: entries, selectedHistoryIds: [2] });
    render(<HistoryTab {...props} />);
    const boxes = screen.getAllByLabelText(/for engagement report/i);
    expect(boxes[0]).toBeChecked();
    expect(boxes[1]).not.toBeChecked();
    fireEvent.click(boxes[1]);
    expect(props.toggleHistorySelection).toHaveBeenCalledWith(1);
    fireEvent.click(screen.getAllByRole('button', { name: /^export$/i })[0]);
    expect(Api.ExportJSON).toHaveBeenCalledWith('scan_port_2.json', entries[0].result);
    fireEvent.click(screen.getAllByRole('button', { name: /^delete$/i })[0]);
    expect(props.handleDeleteHistoryEntry).toHaveBeenCalledWith(2);
    expect(screen.getByText(`formatted:${entries[0].result}`)).toBeInTheDocument();
  });

  it('renders port diff, web audit diff and snapshot comparison sections', () => {
    const props = makeProps({
      historyEntries: entries,
      portDiff: { target: 'example.com', latestAt: '2026-12-17T00:00:00Z', previousAt: '', newPorts: [8080], removedPorts: [21] },
      webAuditDiff: {
        target: 'example.com', latestAt: '2026-12-17T00:00:00Z', previousAt: '2026-12-16T00:00:00Z', note: 'two snapshots',
        urlDiffs: [
          {
            url: 'https://example.com', gradeChanged: true, previousGrade: 'B', latestGrade: 'C',
            previousRiskScore: 30, latestRiskScore: 55, riskScoreDelta: 25,
            statusChanged: true, previousStatus: 200, latestStatus: 403,
            certDaysDelta: -1, previousCertDays: 90, latestCertDays: 89,
            newMissingHeaders: ['CSP'], resolvedMissingHeaders: ['HSTS'],
            newFindingIds: ['csp-missing'], resolvedFindingIds: ['hsts-missing'],
          },
          {
            url: 'https://example.com/about', gradeChanged: false, latestGrade: 'A',
            previousRiskScore: 10, latestRiskScore: 10, riskScoreDelta: 0,
            statusChanged: false, certDaysDelta: null,
            newMissingHeaders: [], resolvedMissingHeaders: [], newFindingIds: [], resolvedFindingIds: [],
          },
        ],
      },
      snapshotDiff: {
        scanType: 'port', target: 'example.com',
        olderAt: '2026-12-16T00:00:00Z', newerAt: '2026-12-17T00:00:00Z', note: 'same workspace',
        sections: [{ title: 'Ports', added: ['Port opened: 443'], removed: ['Port closed: 80'], changed: [{ label: 'Banner', from: 'nginx/1.24', to: 'nginx/1.25' }] }],
      },
    });
    render(<HistoryTab {...props} />);
    expect(screen.getByText(/NEW PORT DETECTED · 8080/)).toBeInTheDocument();
    expect(screen.getByText(/Closed · 21/)).toBeInTheDocument();
    expect(screen.getByText(/Grade B/)).toBeInTheDocument();
    expect(screen.getByText(/Risk 30/)).toHaveTextContent('+25');
    expect(screen.getByText(/Status 200/)).toBeInTheDocument();
    expect(screen.getByText(/Cert days 90/)).toBeInTheDocument();
    expect(screen.getByText('New missing: CSP')).toBeInTheDocument();
    expect(screen.getByText('Resolved missing: HSTS')).toBeInTheDocument();
    expect(screen.getByText('New finding: csp-missing')).toBeInTheDocument();
    expect(screen.getByText('Resolved finding: hsts-missing')).toBeInTheDocument();
    expect(screen.getByText(/Grade unchanged \(A\)/)).toBeInTheDocument();
    expect(screen.getByText('No compared changes detected.')).toBeInTheDocument();
    expect(screen.getByText(/Snapshot comparison · port/)).toBeInTheDocument();
    expect(screen.getByText('+ Port opened: 443')).toBeInTheDocument();
    expect(screen.getByText('− Port closed: 80')).toBeInTheDocument();
    expect(screen.getByText(/nginx\/1\.24/)).toBeInTheDocument();
  });

  it('shows empty and busy states with disabled actions', () => {
    const { rerender } = render(<HistoryTab {...makeProps()} />);
    expect(screen.getByText(/No history records match/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /compare selected snapshots \(0\/2\)/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /export history json/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /engagement json \(0\)/i })).toBeDisabled();
    rerender(<HistoryTab {...makeProps({ isHistoryBusy: true })} />);
    expect(screen.getByRole('button', { name: /loading/i })).toBeDisabled();
    expect(screen.queryByText(/No history records match/)).not.toBeInTheDocument();
  });
});

describe('WorkspacesTab', () => {
  function makeProps(overrides: Record<string, unknown> = {}) {
    return {
      activeTab: 'workspaces', formatHistoryResult: vi.fn((r: string) => `fmt:${r}`),
      handleAssignHistoryToWorkspace: vi.fn(), handleCreateWorkspace: vi.fn(),
      handleDeleteWorkspace: vi.fn(), historyEntries: [], newWorkspaceDesc: '',
      newWorkspaceName: '', selectedHistoryIds: [], selectedWorkspaceID: null,
      setHistoryEntries: vi.fn(), setNewWorkspaceDesc: vi.fn(), setNewWorkspaceName: vi.fn(),
      setSelectedWorkspaceID: vi.fn(), toggleHistorySelection: vi.fn(),
      workspaceError: '', workspaces: [], ...overrides,
    } as any;
  }

  const workspaces = [
    { id: 5, name: 'Client Corp', description: 'Q4 engagement', createdAt: '2026-12-01T00:00:00Z' },
    { id: 6, name: 'Lab', description: '', createdAt: '2026-12-02T00:00:00Z' },
  ];
  const entries = [entry(2, 'port', 'example.com', [{ port: 443 }])];

  it('shows empty state, error, and disables create until named', () => {
    const props = makeProps({ workspaceError: 'name taken' });
    render(<WorkspacesTab {...props} />);
    expect(screen.getByText('No workspaces yet. Create one above.')).toBeInTheDocument();
    expect(screen.getByText('name taken')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /create workspace/i })).toBeDisabled();
    fireEvent.change(screen.getByPlaceholderText(/workspace name/i), { target: { value: 'New Client' } });
    expect(props.setNewWorkspaceName).toHaveBeenCalledWith('New Client');
    fireEvent.change(screen.getByPlaceholderText(/description \(optional\)/i), { target: { value: 'desc' } });
    expect(props.setNewWorkspaceDesc).toHaveBeenCalledWith('desc');
  });

  it('creates, selects/deselects and deletes workspaces', () => {
    const props = makeProps({ workspaces, newWorkspaceName: 'New Client', selectedWorkspaceID: 5, historyEntries: entries });
    render(<WorkspacesTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /create workspace/i }));
    expect(props.handleCreateWorkspace).toHaveBeenCalled();
    expect(screen.getByText('Client Corp')).toBeInTheDocument();
    expect(screen.getByText('Active')).toBeInTheDocument();
    expect(screen.getByText('Q4 engagement')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^deselect$/i }));
    expect(props.setSelectedWorkspaceID).toHaveBeenCalledWith(null);
    fireEvent.click(screen.getByRole('button', { name: /^select$/i }));
    expect(props.setSelectedWorkspaceID).toHaveBeenCalledWith(6);
    fireEvent.click(screen.getAllByRole('button', { name: /^delete$/i })[1]);
    expect(props.handleDeleteWorkspace).toHaveBeenCalledWith(6);
  });

  it('assigns history entries and loads workspace scans', async () => {
    (Api.GetWorkspaceScans as any).mockResolvedValue(entries);
    const props = makeProps({ workspaces, selectedWorkspaceID: 5, historyEntries: entries, selectedHistoryIds: [2] });
    render(<WorkspacesTab {...props} />);
    expect(screen.getByText(/Assign History Entries/)).toBeInTheDocument();
    const box = screen.getByRole('checkbox');
    expect(box).toBeChecked();
    fireEvent.click(box);
    expect(props.toggleHistorySelection).toHaveBeenCalledWith(2);
    fireEvent.click(screen.getByRole('button', { name: /^assign$/i }));
    expect(props.handleAssignHistoryToWorkspace).toHaveBeenCalledWith(2);
    expect(screen.getByText(`fmt:${entries[0].result}`)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /load workspace scans/i }));
    await waitFor(() => expect(Api.GetWorkspaceScans).toHaveBeenCalledWith(5, 50));
    await waitFor(() => expect(props.setHistoryEntries).toHaveBeenCalledWith(entries));
  });
});
