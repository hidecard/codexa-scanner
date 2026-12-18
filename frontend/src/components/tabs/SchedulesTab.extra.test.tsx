import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { SchedulesTab } from './SchedulesTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  CreateScheduledScan: vi.fn(), ListScheduledScans: vi.fn(), DeleteScheduledScan: vi.fn(),
  RunScheduledScan: vi.fn(), UpdateScheduledScan: vi.fn(), SetScheduleAlertMode: vi.fn(),
  GetAlertSettings: vi.fn(), SaveAlertSettings: vi.fn(), SendTelegramTest: vi.fn(), SendDiscordTest: vi.fn(), GetEncryptionStatus: vi.fn(),
}));

const workspaces = [{ id: 1, name: 'Client' }, { id: 2, name: 'Lab' }];
const schedule = {
  id: 3, workspaceId: 1, name: 'Daily site', enabled: true, scanTypes: ['http'],
  targets: ['https://example.com'], scheduleCron: '0 2 * * *', alertMode: 'worsening',
  lastGrade: 'B', lastRisk: 30, lastRunAt: '2026-12-17T02:00:00Z',
  nextRunAt: '2026-12-18T02:00:00Z',
};

beforeEach(() => {
  vi.clearAllMocks();
  (Api.ListScheduledScans as any).mockResolvedValue([]);
  (Api.GetAlertSettings as any).mockResolvedValue({ telegramConfigured: false, telegramChatId: '', discordConfigured: false });
  (Api.GetEncryptionStatus as any).mockResolvedValue({ enabled: true, keySource: 'keyfile' });
});

describe('SchedulesTab extra flows', () => {
  it('toggles enabled, deletes, and reports an alert-fired run', async () => {
    (Api.ListScheduledScans as any).mockResolvedValue([schedule]);
    (Api.UpdateScheduledScan as any).mockResolvedValue(undefined);
    (Api.RunScheduledScan as any).mockResolvedValue({ alertFired: true });
    (Api.DeleteScheduledScan as any).mockResolvedValue(undefined);
    render(<SchedulesTab activeTab="schedules" workspaces={workspaces} />);
    expect(await screen.findByText(/Daily site/)).toBeInTheDocument();
    expect(screen.getAllByText(/Daily \(02:00 UTC\)/).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('checkbox'));
    await waitFor(() => expect(Api.UpdateScheduledScan).toHaveBeenCalledWith(
      3, 'Daily site', false, ['http'], ['https://example.com'], '0 2 * * *', '', ''));

    fireEvent.click(screen.getByText('Run now'));
    expect(await screen.findByText('Alert sent.')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Delete'));
    await waitFor(() => expect(Api.DeleteScheduledScan).toHaveBeenCalledWith(3));
  });

  it('surfaces run/create errors and switches workspace + language', async () => {
    (Api.ListScheduledScans as any).mockImplementation(async (ws: number) => (ws === 2 ? [{ ...schedule, id: 9, name: 'Lab scan', scheduleCron: 'custom cron', alertMode: '', lastGrade: undefined, lastRunAt: undefined, nextRunAt: undefined }] : [schedule]));
    (Api.RunScheduledScan as any).mockRejectedValue(new Error('target unreachable'));
    (Api.CreateScheduledScan as any).mockRejectedValue(new Error('invalid cron'));
    render(<SchedulesTab activeTab="schedules" workspaces={workspaces} />);
    expect(await screen.findByText(/Daily site/)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Run now'));
    expect(await screen.findByText('target unreachable')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Broken' } });
    fireEvent.change(screen.getByLabelText(/Target URL/), { target: { value: 'https://example.com' } });
    fireEvent.change(screen.getByLabelText('Interval'), { target: { value: '0 * * * *' } });
    fireEvent.change(screen.getByLabelText('Alert'), { target: { value: 'any' } });
    fireEvent.click(screen.getByText('Create schedule'));
    expect(await screen.findByText('invalid cron')).toBeInTheDocument();
    expect(Api.CreateScheduledScan).toHaveBeenCalledWith(1, 'Broken', ['http'], ['https://example.com'], '0 * * * *', '', '');

    fireEvent.change(screen.getByLabelText('Workspace'), { target: { value: '2' } });
    expect(await screen.findByText(/Lab scan/)).toBeInTheDocument();
    expect(screen.getByText(/custom cron/)).toBeInTheDocument();
    await waitFor(() => expect(Api.ListScheduledScans).toHaveBeenCalledWith(2));

    fireEvent.click(screen.getByRole('button', { name: 'မြန်မာ' }));
    expect(screen.getByText('အချိန်သတ် ပြန်စစ်ဆေးမှုများ')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByText('Scheduled Re-scans')).toBeInTheDocument();
  });

  it('shows configured alert state and sends test messages', async () => {
    (Api.GetAlertSettings as any).mockResolvedValue({ telegramConfigured: true, telegramChatId: '42', discordConfigured: true });
    (Api.SendTelegramTest as any).mockResolvedValue(undefined);
    (Api.SendDiscordTest as any).mockRejectedValue(new Error('webhook 404'));
    render(<SchedulesTab activeTab="schedules" workspaces={workspaces} />);
    expect(await screen.findByText(/Telegram alerts/)).toHaveTextContent('configured');
    expect(screen.getByLabelText('Chat ID')).toHaveValue('42');

    fireEvent.click(screen.getByText('Send Telegram test'));
    expect(await screen.findByText('Telegram test sent.')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Send Discord test'));
    expect(await screen.findByText('webhook 404')).toBeInTheDocument();
  });

  it('reports save-settings and list errors', async () => {
    (Api.ListScheduledScans as any).mockRejectedValue(new Error('db locked'));
    (Api.SaveAlertSettings as any).mockRejectedValue(new Error('cannot store token'));
    render(<SchedulesTab activeTab="schedules" workspaces={workspaces} />);
    expect(await screen.findByText('db locked')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Save alert settings'));
    expect(await screen.findByText('cannot store token')).toBeInTheDocument();
  });

  it('renders empty state without workspaces and nothing when inactive', async () => {
    const { rerender } = render(<SchedulesTab activeTab="schedules" workspaces={[]} />);
    expect(await screen.findByText(/No schedules yet/)).toBeInTheDocument();
    expect(screen.getByText('Create schedule')).toBeDisabled();
    rerender(<SchedulesTab activeTab="dashboard" workspaces={workspaces} />);
    expect(screen.queryByText('Scheduled Re-scans')).not.toBeInTheDocument();
  });
});
