import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import * as AppApi from '../wailsjs/go/main/App';
import App from './App';

// Mock wailsjs bindings
vi.mock('../wailsjs/go/main/App', () => ({
  StartPortScan: vi.fn(),
  StopPortScan: vi.fn(),
  StartCIDRSweep: vi.fn(),
  AnalyzeBulkURLs: vi.fn(),
  ExportJSON: vi.fn(),
  ExportPortsCSV: vi.fn(),
  ExportText: vi.fn(),
  ExportPDF: vi.fn(),
  EnumerateSubdomains: vi.fn(),
  FuzzPaths: vi.fn(),
  InspectTLS: vi.fn(),
  IPInformation: vi.fn(),
  DNSIntelligence: vi.fn(),
  SearchScanHistory: vi.fn(),
  DiffLatestPortScans: vi.fn(),
  DiffHistoryEntries: vi.fn(),
  DiffLatestWebAuditScans: vi.fn(),
  DeleteScanHistoryEntry: vi.fn(),
  ClearScanHistory: vi.fn(),
  GetRemediationKnowledge: vi.fn(),
  PauseScans: vi.fn(),
  ResumeScans: vi.fn(),
  IsScansPaused: vi.fn(),
  CreateWorkspace: vi.fn(),
  ListWorkspaces: vi.fn(),
  DeleteWorkspace: vi.fn(),
  GetWorkspaceScans: vi.fn(),
  UpdateHistoryWorkspace: vi.fn(),
  GetFindingTags: vi.fn(),
  GetFindingNotes: vi.fn(),
  SetFindingTag: vi.fn(),
  SetFindingNote: vi.fn(),
  DeleteFindingTag: vi.fn(),
  DeleteFindingNote: vi.fn(),
  ImportNmapXML: vi.fn(),
  ImportNmapXMLFile: vi.fn(),
  ImportNmapXMLToWorkspace: vi.fn(),
  ImportSubdomains: vi.fn(),
  ImportSubdomainsFile: vi.fn(),
  ImportSubdomainsToWorkspace: vi.fn(),
  InspectHTTP: vi.fn(),
  ReplayHTTPRequest: vi.fn(),
  SyncLatestCVEs: vi.fn(),
  CreateScheduledScan: vi.fn(),
  ListScheduledScans: vi.fn(),
  DeleteScheduledScan: vi.fn(),
  RunScheduledScan: vi.fn(),
  UpdateScheduledScan: vi.fn(),
  SetScheduleAlertMode: vi.fn(),
  GetAlertSettings: vi.fn(),
  SaveAlertSettings: vi.fn(),
  SendTelegramTest: vi.fn(),
  SendDiscordTest: vi.fn(),
  GetLatestThreatFeed: vi.fn(),
  SyncLiveCVEFeed: vi.fn(),
  GetCachedCVEFeed: vi.fn(),
  GetHistoryDBPath: vi.fn(),
  IsHistoryDBReady: vi.fn(),
}));

vi.mock('../wailsjs/runtime/runtime', () => ({
  EventsOn: vi.fn(),
  EventsOff: vi.fn(),
  BrowserOpenURL: vi.fn(),
}));

describe('App Component - Critical Flows', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([]);
    vi.mocked(AppApi.ListWorkspaces).mockResolvedValue([]);
    vi.mocked(AppApi.GetFindingTags).mockResolvedValue([]);
    vi.mocked(AppApi.GetFindingNotes).mockResolvedValue([]);
    vi.mocked(AppApi.DiffLatestPortScans).mockResolvedValue({ target: '', newPorts: [], removedPorts: [] } as never);
    vi.mocked(AppApi.DiffLatestWebAuditScans).mockResolvedValue({ target: '', urlDiffs: [] } as never);
  });

  const historyEntry = (id: number, scanType: string, target: string, result: unknown) => ({
    id, scanType, target, result: JSON.stringify(result), createdAt: '2026-12-17T00:00:00Z',
  }) as never;

  const openHistoryTab = () => {
    fireEvent.click(screen.getByRole('button', { name: /reports & history/i }));
    fireEvent.click(screen.getByText('History', { exact: true }));
  };

  describe('History Search/Filter', () => {
    it('should show history tab with search input', async () => {
      render(<App />);
      
      const reportsDropdown = screen.getByRole('button', { name: /reports & history/i });
      fireEvent.click(reportsDropdown);
      
      const historyTab = screen.getByText('History');
      fireEvent.click(historyTab);
      
      // The search input placeholder is "Search target…" 
      const searchInput = screen.getByPlaceholderText(/search target/i);
      expect(searchInput).toBeInTheDocument();
      
      fireEvent.change(searchInput, { target: { value: 'example.com' } });
      expect(searchInput).toHaveValue('example.com');
    });

    it('should filter history by scan type (select element)', async () => {
      render(<App />);
      
      const reportsDropdown = screen.getByRole('button', { name: /reports & history/i });
      fireEvent.click(reportsDropdown);
      
      const historyTab = screen.getByText('History');
      fireEvent.click(historyTab);
      
      // The select element is a combobox without a name
      const typeFilter = screen.getByRole('combobox');
      expect(typeFilter).toBeInTheDocument();
    });
  });

  describe('Command Palette (Ctrl+K)', () => {
    it('should have command palette button in header', async () => {
      render(<App />);
      
      const paletteButton = screen.getByTitle(/command palette/i);
      expect(paletteButton).toBeInTheDocument();
    });

    it('should navigate to Asset Tree from the palette', () => {
      render(<App />);

      fireEvent.click(screen.getByTitle(/command palette/i));
      const paletteInput = screen.getByPlaceholderText(/go to module or action/i);
      expect(paletteInput).toBeInTheDocument();
      fireEvent.click(screen.getByRole('button', { name: /^asset tree module$/i }));

      expect(screen.getByRole('heading', { name: /visual attack surface/i })).toBeInTheDocument();
    });
  });

  describe('Scope confirmation', () => {
    it('should keep live scan disabled until the exact scope is confirmed and reset on target change', () => {
      render(<App />);

      fireEvent.click(screen.getByRole('button', { name: /assessment/i }));
      fireEvent.click(screen.getByText('Ports', { exact: true }));

      const startButton = screen.getByRole('button', { name: /start live scan/i });
      const confirmation = screen.getAllByRole('checkbox')[0];
      expect(startButton).toBeDisabled();

      fireEvent.click(confirmation);
      expect(startButton).not.toBeDisabled();

      const targetInput = screen.getByDisplayValue('scanme.nmap.org');
      fireEvent.change(targetInput, { target: { value: 'example.com' } });
      expect(confirmation).not.toBeChecked();
      expect(startButton).toBeDisabled();
    });
  });

  describe('Rate limiter controls', () => {
    it('should allow bounded Web Audit RPS and jitter values', () => {
      render(<App />);

      fireEvent.click(screen.getByRole('button', { name: /web security/i }));
      fireEvent.click(screen.getByText('Web Audit', { exact: true }));

      const zeroInputs = screen.getAllByDisplayValue('0');
      expect(zeroInputs.length).toBeGreaterThanOrEqual(2);
      fireEvent.change(zeroInputs[0], { target: { value: '25' } });
      fireEvent.change(zeroInputs[1], { target: { value: '150' } });

      expect(screen.getByDisplayValue('25')).toBeInTheDocument();
      expect(screen.getByDisplayValue('150')).toBeInTheDocument();
    });
  });

  describe('Workspace CRUD', () => {
    it('should show workspaces tab', async () => {
      render(<App />);
      
      const settingsDropdown = screen.getByRole('button', { name: /settings/i });
      fireEvent.click(settingsDropdown);
      
      const workspacesTab = screen.getByText('Workspaces');
      fireEvent.click(workspacesTab);
      
      // Should show workspace UI - use getAllByText since there are multiple elements
      const workspaceElements = screen.getAllByText(/workspaces/i);
      expect(workspaceElements.length).toBeGreaterThan(0);
    });
  });

  describe('Finding Tag/Note Persistence', () => {
    it('saves a tag and note for a finding opened from the Asset Tree', async () => {
      vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([
        historyEntry(7, 'http', 'https://example.com', [{ url: 'https://example.com', grade: 'C', riskScore: 55, findings: [{ id: 'csp-missing', title: 'CSP missing', severity: 'medium' }] }]),
      ]);
      vi.mocked(AppApi.GetFindingTags).mockResolvedValue([{ id: 1, historyId: 7, findingId: 'csp-missing', tag: 'needs_review' }] as never);
      vi.mocked(AppApi.GetFindingNotes).mockResolvedValue([{ id: 1, historyId: 7, findingId: 'csp-missing', note: 'checked with owner' }] as never);
      render(<App />);
      await waitFor(() => expect(AppApi.SearchScanHistory).toHaveBeenCalled());

      fireEvent.click(screen.getByRole('button', { name: /reports & history/i }));
      fireEvent.click(screen.getByText('Asset Tree', { exact: true }));
      fireEvent.click(await screen.findByRole('button', { name: /expand all/i }));
      fireEvent.click(await screen.findByRole('button', { name: /csp missing/i }));

      expect(await screen.findByLabelText(/finding tag/i)).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText(/finding tag/i), { target: { value: 'needs_review' } });
      fireEvent.click(screen.getByRole('button', { name: /save tag/i }));
      await waitFor(() => expect(AppApi.SetFindingTag).toHaveBeenCalledWith(7, 'csp-missing', 'needs_review'));

      fireEvent.change(screen.getByLabelText(/finding note/i), { target: { value: 'checked with owner' } });
      fireEvent.click(screen.getByRole('button', { name: /save note/i }));
      await waitFor(() => expect(AppApi.SetFindingNote).toHaveBeenCalledWith(7, 'csp-missing', 'checked with owner'));
    });
  });

  describe('History delete/clear and error reset', () => {
    it('deletes one entry only after confirmation, then clears all', async () => {
      vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([historyEntry(3, 'port', 'example.com', [{ port: 443 }])]);
      const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
      render(<App />);
      openHistoryTab();
      const deleteButton = await screen.findByRole('button', { name: /^delete$/i });
      fireEvent.click(deleteButton);
      expect(AppApi.DeleteScanHistoryEntry).not.toHaveBeenCalled();

      confirmSpy.mockReturnValue(true);
      fireEvent.click(deleteButton);
      await waitFor(() => expect(AppApi.DeleteScanHistoryEntry).toHaveBeenCalledWith(3));

      fireEvent.click(screen.getByRole('button', { name: /clear all history/i }));
      await waitFor(() => expect(AppApi.ClearScanHistory).toHaveBeenCalled());
      confirmSpy.mockRestore();
    });

    it('shows a history error and clears it on a successful refresh', async () => {
      vi.mocked(AppApi.SearchScanHistory).mockRejectedValueOnce(new Error('db locked'));
      render(<App />);
      openHistoryTab();
      expect(await screen.findByRole('alert')).toHaveTextContent(/db locked/i);
      vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([]);
      fireEvent.click(screen.getByRole('button', { name: /refresh \/ search/i }));
      await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
    });
  });

  describe('Snapshot comparison (P21.1)', () => {
    it('compares exactly two selected history entries and renders sections', async () => {
      vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([
        historyEntry(2, 'port', 'example.com', [{ port: 443 }]),
        historyEntry(1, 'port', 'example.com', [{ port: 80 }]),
      ]);
      vi.mocked(AppApi.DiffHistoryEntries).mockResolvedValue({
        scanType: 'port', target: 'example.com', olderId: 1, newerId: 2,
        olderAt: '2026-12-16T00:00:00Z', newerAt: '2026-12-17T00:00:00Z',
        sections: [{ title: 'Ports', added: ['Port opened: 443/HTTPS'], removed: ['Port closed: 80/HTTP'], changed: [] }],
      } as never);
      render(<App />);
      openHistoryTab();
      const boxes = await screen.findAllByLabelText(/select example\.com for engagement report/i);
      expect(screen.getByRole('button', { name: /compare selected snapshots \(0\/2\)/i })).toBeDisabled();
      fireEvent.click(boxes[0]);
      fireEvent.click(boxes[1]);
      fireEvent.click(screen.getByRole('button', { name: /compare selected snapshots \(2\/2\)/i }));
      await waitFor(() => expect(AppApi.DiffHistoryEntries).toHaveBeenCalledWith(2, 1));
      expect(await screen.findByText(/port opened: 443\/https/i)).toBeInTheDocument();
      expect(screen.getByText(/port closed: 80\/http/i)).toBeInTheDocument();
    });
  });

  describe('Workspace create/delete', () => {
    it('creates a workspace and deletes it after confirmation', async () => {
      vi.mocked(AppApi.CreateWorkspace).mockResolvedValue(5 as never);
      vi.mocked(AppApi.ListWorkspaces)
        .mockResolvedValueOnce([])
        .mockResolvedValue([{ id: 5, name: 'Client Corp', description: '', createdAt: '2026-12-17T00:00:00Z' }] as never);
      const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
      render(<App />);
      fireEvent.click(screen.getByRole('button', { name: /settings/i }));
      fireEvent.click(screen.getByText('Workspaces', { exact: true }));
      fireEvent.change(screen.getByPlaceholderText(/workspace name/i), { target: { value: 'Client Corp' } });
      fireEvent.click(screen.getByRole('button', { name: /create workspace/i }));
      await waitFor(() => expect(AppApi.CreateWorkspace).toHaveBeenCalledWith('Client Corp', ''));
      expect(await screen.findByText('Client Corp')).toBeInTheDocument();
      fireEvent.click(screen.getByRole('button', { name: /^delete$/i }));
      await waitFor(() => expect(AppApi.DeleteWorkspace).toHaveBeenCalledWith(5));
      confirmSpy.mockRestore();
    });
  });

  describe('Command palette keyboard and Re-scan', () => {
    it('opens the palette with Ctrl+K and closes with Escape', async () => {
      render(<App />);
      fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
      expect(await screen.findByPlaceholderText(/go to module or action/i)).toBeInTheDocument();
      fireEvent.keyDown(window, { key: 'Escape' });
      await waitFor(() => expect(screen.queryByPlaceholderText(/go to module or action/i)).not.toBeInTheDocument());
    });

    it('re-scans the saved port target from the dashboard button', async () => {
      vi.mocked(AppApi.SearchScanHistory).mockResolvedValue([historyEntry(1, 'port', 'scanme.nmap.org', [{ port: 22 }, { port: 443 }])]);
      render(<App />);
      const button = await screen.findByRole('button', { name: /re-scan & compare/i });
      fireEvent.click(button);
      await waitFor(() => expect(AppApi.StartPortScan).toHaveBeenCalledWith('scanme.nmap.org', 22, 443, 200, 800, true));
    });
  });

  describe('Navigation Grouping', () => {
    it('should render all 6 navigation groups', async () => {
      render(<App />);
      
      // Use getByRole for buttons to be more specific
      expect(screen.getByRole('button', { name: /dashboard/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /network intelligence/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /web security/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /assessment/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /reports & history/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /settings/i })).toBeInTheDocument();
    });

    it('should list every module exactly once across the 6 groups', () => {
      render(<App />);

      const seen: string[] = ['Dashboard'];
      for (const group of [/network intelligence/i, /web security/i, /assessment/i, /reports & history/i, /settings/i]) {
        fireEvent.click(screen.getByRole('button', { name: group }));
        const nav = screen.getByRole('navigation', { name: /scanner modules/i });
        nav.querySelectorAll('div.absolute button').forEach((b) => seen.push(b.textContent || ''));
      }
      expect(seen).toHaveLength(17);
      expect(new Set(seen).size).toBe(17);
    });

    it('should open the Visual Attack Surface Asset Tree view', () => {
      render(<App />);

      fireEvent.click(screen.getByRole('button', { name: /reports & history/i }));
      fireEvent.click(screen.getByText('Asset Tree', { exact: true }));

      expect(screen.getByRole('heading', { name: /visual attack surface/i })).toBeInTheDocument();
      expect(screen.getByPlaceholderText(/filter assets/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /export json/i })).toBeDisabled();
    });
  });
});
