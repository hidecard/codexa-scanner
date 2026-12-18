import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { SchedulesTab } from './SchedulesTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  CreateScheduledScan: vi.fn(), ListScheduledScans: vi.fn(), DeleteScheduledScan: vi.fn(),
  RunScheduledScan: vi.fn(), UpdateScheduledScan: vi.fn(), SetScheduleAlertMode: vi.fn(),
  GetAlertSettings: vi.fn(), SaveAlertSettings: vi.fn(), SendTelegramTest: vi.fn(), SendDiscordTest: vi.fn(), GetEncryptionStatus: vi.fn(),
}));

const ws = [{ id: 1, name: 'Client' }];

beforeEach(() => {
  vi.clearAllMocks();
  (Api.ListScheduledScans as any).mockResolvedValue([]);
  (Api.GetAlertSettings as any).mockResolvedValue({ telegramConfigured: false, telegramChatId: '', discordConfigured: false });
  (Api.GetEncryptionStatus as any).mockResolvedValue({ enabled: true, keySource: 'keyring' });
});

describe('SchedulesTab', () => {
  it('creates a schedule with alert mode', async () => {
    (Api.CreateScheduledScan as any).mockResolvedValue(7);
    (Api.SetScheduleAlertMode as any).mockResolvedValue(undefined);
    render(<SchedulesTab activeTab="schedules" workspaces={ws} />);
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Daily site' } });
    fireEvent.change(screen.getByLabelText(/Target URL/), { target: { value: 'https://example.com' } });
    fireEvent.click(screen.getByText('Create schedule'));
    await waitFor(() => expect(Api.CreateScheduledScan).toHaveBeenCalledWith(
      1, 'Daily site', ['http'], ['https://example.com'], '0 2 * * *', '', ''));
    await waitFor(() => expect(Api.SetScheduleAlertMode).toHaveBeenCalledWith(7, 'worsening'));
  });

  it('lists schedules and runs now', async () => {
    (Api.ListScheduledScans as any).mockResolvedValue([{
      id: 3, workspaceId: 1, name: 'Daily site', enabled: true, scanTypes: ['http'],
      targets: ['https://example.com'], scheduleCron: '0 2 * * *', alertMode: 'worsening',
      lastGrade: 'B', lastRisk: 30, nextRunAt: new Date(Date.now() + 3600e3).toISOString(),
    }]);
    (Api.RunScheduledScan as any).mockResolvedValue({ alertFired: false });
    render(<SchedulesTab activeTab="schedules" workspaces={ws} />);
    expect(await screen.findByText(/Daily site/)).toBeTruthy();
    expect(screen.getByText(/Grade B/)).toBeTruthy();
    fireEvent.click(screen.getByText('Run now'));
    await waitFor(() => expect(Api.RunScheduledScan).toHaveBeenCalledWith(3));
  });

  it('saves telegram settings without echoing token back', async () => {
    (Api.SaveAlertSettings as any).mockResolvedValue(undefined);
    render(<SchedulesTab activeTab="schedules" workspaces={ws} />);
    fireEvent.change(screen.getByLabelText(/Bot token/), { target: { value: 'tok123' } });
    fireEvent.change(screen.getByLabelText('Chat ID'), { target: { value: '42' } });
    fireEvent.click(screen.getByText('Save alert settings'));
    await waitFor(() => expect(Api.SaveAlertSettings).toHaveBeenCalledWith('tok123', '42', ''));
    await waitFor(() => expect((screen.getByLabelText(/Bot token/) as HTMLInputElement).value).toBe(''));
  });
  it('shows history encryption status', async () => {
    render(<SchedulesTab activeTab="schedules" workspaces={ws} />);
    await waitFor(() => expect(screen.getByText(/History encryption: ON \(AES-256-GCM, key: keyring\)/)).toBeTruthy());
  });
});
