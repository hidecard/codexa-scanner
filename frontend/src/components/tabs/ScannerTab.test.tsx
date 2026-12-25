import React, { useState } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import * as Api from '../../../wailsjs/go/main/App';
import { ScannerTab } from './ScannerTab';

vi.mock('../../../wailsjs/go/main/App', () => ({
  ExportJSON: vi.fn(), ExportPortsCSV: vi.fn(),
}));

const findings = [
  { port: 22, service: 'ssh', banner: 'OpenSSH_9.6' },
  { port: 443, service: 'https', banner: '' },
];

const cidrResults = {
  cidr: '192.168.1.0/24', liveHosts: 2, scanned: 254,
  hosts: [
    { ip: '192.168.1.10', hostname: 'router.local', ports: [{ port: 80, service: 'http', banner: 'nginx' }, { port: 443, service: 'https', banner: '' }] },
    { ip: '192.168.1.11', hostname: '', ports: [{ port: 22, service: 'ssh', banner: 'OpenSSH' }] },
    { ip: '192.168.1.12', hostname: 'silent.local', ports: [] },
  ],
};

function makeProps(overrides: Record<string, unknown> = {}) {
  return {
    activeTab: 'scanner',
    cidrEndPort: 1024, cidrError: '', cidrJitterMs: 0, cidrProgress: 0,
    cidrResults: null, cidrRps: 0, cidrScopeConfirmed: false, cidrStartPort: 1,
    cidrTarget: '192.168.1.0/24', cidrTimeoutMs: 800, cidrWorkers: 20,
    endPort: 1024, findings: [],
    handleStartCIDRSweep: vi.fn(), handleStartScan: vi.fn(),
    handleStopCIDRSweep: vi.fn(), handleStopScan: vi.fn(),
    isCIDRScanning: false, isScanning: false, progress: 0,
    resolvedScanTarget: '', scanError: '', scopeConfirmed: false,
    setCidrEndPort: vi.fn(), setCidrJitterMs: vi.fn(), setCidrRps: vi.fn(),
    setCidrScopeConfirmed: vi.fn(), setCidrStartPort: vi.fn(), setCidrTarget: vi.fn(),
    setCidrTimeoutMs: vi.fn(), setCidrWorkers: vi.fn(), setEndPort: vi.fn(),
    setScopeConfirmed: vi.fn(), setStartPort: vi.fn(), setTarget: vi.fn(),
    setTimeoutMs: vi.fn(), setWorkers: vi.fn(),
    startPort: 1, target: 'scanme.nmap.org', timeoutMs: 800, workers: 200,
    ...overrides,
  } as any;
}

beforeEach(() => vi.clearAllMocks());

describe('ScannerTab port scan form', () => {
  it('resets scope confirmation when target or port range changes', () => {
    const props = makeProps({ scopeConfirmed: true });
    const { container } = render(<ScannerTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('scanme.nmap.org'), { target: { value: 'example.com' } });
    expect(props.setTarget).toHaveBeenCalledWith('example.com');
    expect(props.setScopeConfirmed).toHaveBeenCalledWith(false);

    const numbers = container.querySelectorAll('input[type="number"]');
    // Order: start, end, workers, timeout, then CIDR start/end/workers/timeout/rps/jitter.
    fireEvent.change(numbers[0], { target: { value: '20' } });
    fireEvent.change(numbers[1], { target: { value: '2000' } });
    fireEvent.change(numbers[2], { target: { value: '100' } });
    fireEvent.change(numbers[3], { target: { value: '1500' } });
    expect(props.setStartPort).toHaveBeenCalledWith(20);
    expect(props.setEndPort).toHaveBeenCalledWith(2000);
    expect(props.setWorkers).toHaveBeenCalledWith(100);
    expect(props.setTimeoutMs).toHaveBeenCalledWith(1500);
  });

  it('applies every port preset and clears scope confirmation', () => {
    const props = makeProps();
    render(<ScannerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Top 100' }));
    expect(props.setStartPort).toHaveBeenCalledWith(1);
    expect(props.setEndPort).toHaveBeenCalledWith(100);
    fireEvent.click(screen.getByRole('button', { name: 'Top 1000' }));
    expect(props.setEndPort).toHaveBeenCalledWith(1000);
    fireEvent.click(screen.getByRole('button', { name: 'Web Ports' }));
    expect(props.setStartPort).toHaveBeenCalledWith(80);
    expect(props.setEndPort).toHaveBeenCalledWith(8443);
    fireEvent.click(screen.getByRole('button', { name: 'Full (1-1024)' }));
    expect(props.setEndPort).toHaveBeenCalledWith(1024);
    expect(props.setScopeConfirmed).toHaveBeenCalledWith(false);
  });

  it('gates Start on scope confirmation and starts when confirmed', () => {
    const props = makeProps();
    const { rerender } = render(<ScannerTab {...props} />);
    expect(screen.getByRole('button', { name: /start live scan/i })).toBeDisabled();
    fireEvent.click(screen.getAllByRole('checkbox')[0]);
    expect(props.setScopeConfirmed).toHaveBeenCalledWith(true);
    rerender(<ScannerTab {...makeProps({ scopeConfirmed: true, handleStartScan: props.handleStartScan })} />);
    fireEvent.click(screen.getByRole('button', { name: /start live scan/i }));
    expect(props.handleStartScan).toHaveBeenCalled();
  });

  it('shows stop button, progress, pinned address, error and findings while scanning', () => {
    const props = makeProps({
      isScanning: true, progress: 42, findings, scopeConfirmed: true,
      resolvedScanTarget: '45.33.32.156', scanError: 'some ports timed out',
    });
    render(<ScannerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /stop scan \(42%\)/i }));
    expect(props.handleStopScan).toHaveBeenCalled();
    expect(screen.getByText(/Pinned scan address:/)).toHaveTextContent('45.33.32.156');
    expect(screen.getByText('some ports timed out')).toBeInTheDocument();
    expect(screen.getByText('2 Open Ports Found')).toBeInTheDocument();
    expect(screen.getByText('22/tcp')).toBeInTheDocument();
    expect(screen.getByText('OpenSSH_9.6')).toBeInTheDocument();
    expect(screen.getByText('443/tcp')).toBeInTheDocument();
    expect(screen.getAllByText('OPEN')).toHaveLength(2);
    // Inputs disabled mid-scan.
    expect(screen.getByDisplayValue('scanme.nmap.org')).toBeDisabled();
  });

  it('exports findings as CSV and JSON', () => {
    render(<ScannerTab {...makeProps({ findings })} />);
    fireEvent.click(screen.getByRole('button', { name: /export csv/i }));
    expect(Api.ExportPortsCSV).toHaveBeenCalledWith(findings);
    fireEvent.click(screen.getByRole('button', { name: /^export json$/i }));
    expect(Api.ExportJSON).toHaveBeenCalledWith('port_scan.json', JSON.stringify(findings));
  });

  it('shows empty states for idle and probing scans', () => {
    const { rerender } = render(<ScannerTab {...makeProps()} />);
    expect(screen.getByText('No open ports displayed yet. Confirm scope, then start a scan.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /export csv/i })).not.toBeInTheDocument();
    rerender(<ScannerTab {...makeProps({ isScanning: true })} />);
    expect(screen.getByText('Probing ports...')).toBeInTheDocument();
  });
});

describe('ScannerTab CIDR sweep', () => {
  it('wires CIDR inputs and resets its scope confirmation on target/range edits', () => {
    const props = makeProps();
    const { container } = render(<ScannerTab {...props} />);
    fireEvent.change(screen.getByDisplayValue('192.168.1.0/24'), { target: { value: '10.0.0.0/24' } });
    expect(props.setCidrTarget).toHaveBeenCalledWith('10.0.0.0/24');
    expect(props.setCidrScopeConfirmed).toHaveBeenCalledWith(false);

    const numbers = container.querySelectorAll('input[type="number"]');
    fireEvent.change(numbers[4], { target: { value: '22' } });
    fireEvent.change(numbers[5], { target: { value: '443' } });
    fireEvent.change(numbers[6], { target: { value: '10' } });
    fireEvent.change(numbers[7], { target: { value: '2000' } });
    fireEvent.change(numbers[8], { target: { value: '5' } });
    fireEvent.change(numbers[9], { target: { value: '100' } });
    expect(props.setCidrStartPort).toHaveBeenCalledWith(22);
    expect(props.setCidrEndPort).toHaveBeenCalledWith(443);
    expect(props.setCidrWorkers).toHaveBeenCalledWith(10);
    expect(props.setCidrTimeoutMs).toHaveBeenCalledWith(2000);
    expect(props.setCidrRps).toHaveBeenCalledWith(5);
    expect(props.setCidrJitterMs).toHaveBeenCalledWith(100);

    fireEvent.click(screen.getAllByRole('checkbox')[1]);
    expect(props.setCidrScopeConfirmed).toHaveBeenCalledWith(true);
  });

  it('gates sweep start on confirmation, then stops a running sweep', () => {
    const props = makeProps();
    const { rerender } = render(<ScannerTab {...props} />);
    expect(screen.getByRole('button', { name: /start cidr/i })).toBeDisabled();
    rerender(<ScannerTab {...makeProps({ cidrScopeConfirmed: true, handleStartCIDRSweep: props.handleStartCIDRSweep })} />);
    fireEvent.click(screen.getByRole('button', { name: /start cidr/i }));
    expect(props.handleStartCIDRSweep).toHaveBeenCalled();

    const stopProps = makeProps({ isCIDRScanning: true, cidrProgress: 65, cidrError: 'sweep interrupted' });
    rerender(<ScannerTab {...stopProps} />);
    fireEvent.click(screen.getByRole('button', { name: /stop sweep \(65%\)/i }));
    expect(stopProps.handleStopCIDRSweep).toHaveBeenCalled();
    expect(screen.getByText('sweep interrupted')).toBeInTheDocument();
  });

  it('renders sweep hosts with open ports only and exports JSON', () => {
    const { container } = render(<ScannerTab {...makeProps({ cidrResults })} />);
    expect(screen.getByText(/CIDR Sweep Results · 192\.168\.1\.0\/24/)).toBeInTheDocument();
    expect(screen.getByText(/2 Live Hosts \/ 254 Scanned/)).toBeInTheDocument();
    expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
    expect(screen.getByText('router.local')).toBeInTheDocument();
    expect(screen.getByText('80, 443')).toBeInTheDocument();
    expect(container.textContent).toContain('http:80/tcp');
    expect(screen.getByText('nginx')).toBeInTheDocument();
    // Host with no open ports is filtered out of the table.
    expect(screen.queryByText('192.168.1.12')).not.toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: /^export json$/i })[0]);
    expect(Api.ExportJSON).toHaveBeenCalledWith('cidr_sweep_192.168.1.0_24.json', JSON.stringify(cidrResults));
  });

  it('shows empty sweep results for idle and running states', () => {
    const empty = { cidr: '10.0.0.0/24', liveHosts: 0, scanned: 254, hosts: [] };
    const { rerender } = render(<ScannerTab {...makeProps({ cidrResults: empty })} />);
    expect(screen.getByText('No live hosts found.')).toBeInTheDocument();
    rerender(<ScannerTab {...makeProps({ cidrResults: empty, isCIDRScanning: true })} />);
    expect(screen.getByText('Sweeping subnet...')).toBeInTheDocument();
  });

  it('renders nothing when another tab is active', () => {
    render(<ScannerTab {...makeProps({ activeTab: 'analyzer' })} />);
    expect(screen.queryByRole('button', { name: /start live scan/i })).not.toBeInTheDocument();
  });
});

describe('ScannerTab scan profiles', () => {
  it('applies Quick/Full/Stealth to range, workers and timeout and clears scope', () => {
    const props = makeProps({ scopeConfirmed: true });
    render(<ScannerTab {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /quick/i }));
    expect(props.setStartPort).toHaveBeenCalledWith(1);
    expect(props.setEndPort).toHaveBeenCalledWith(1000);
    expect(props.setWorkers).toHaveBeenCalledWith(200);
    expect(props.setTimeoutMs).toHaveBeenCalledWith(500);

    fireEvent.click(screen.getByRole('button', { name: /full ·/i }));
    expect(props.setEndPort).toHaveBeenCalledWith(65535);
    expect(props.setWorkers).toHaveBeenCalledWith(256);
    expect(props.setTimeoutMs).toHaveBeenCalledWith(800);

    fireEvent.click(screen.getByRole('button', { name: /stealth/i }));
    expect(props.setEndPort).toHaveBeenCalledWith(1024);
    expect(props.setWorkers).toHaveBeenCalledWith(10);
    expect(props.setTimeoutMs).toHaveBeenCalledWith(3000);
    // Range changed each time, so scope confirmation is revoked.
    expect(props.setScopeConfirmed).toHaveBeenCalledTimes(3);
    expect(props.setScopeConfirmed).toHaveBeenCalledWith(false);
  });

  it('shows Custom for non-preset values and the applied values summary', () => {
    const { container } = render(<ScannerTab {...makeProps()} />);
    expect(container.querySelector('[data-profile-custom="active"]')).not.toBeNull();
    expect(screen.getByText(/Custom · စိတ်ကြိုက်: ports 1–1024, 200 workers, 800 ms timeout/)).toBeInTheDocument();
    for (const name of [/quick/i, /full ·/i, /stealth/i]) {
      expect(screen.getByRole('button', { name })).toHaveAttribute('aria-pressed', 'false');
    }
  });

  it('marks the matching preset pressed, then editing a field switches to Custom', () => {
    function Harness() {
      const [startPort, setStartPort] = useState(1);
      const [endPort, setEndPort] = useState(1024);
      const [workers, setWorkers] = useState(200);
      const [timeoutMs, setTimeoutMs] = useState(800);
      const [scopeConfirmed, setScopeConfirmed] = useState(false);
      return (
        <ScannerTab
          {...makeProps({
            startPort, setStartPort, endPort, setEndPort,
            workers, setWorkers, timeoutMs, setTimeoutMs,
            scopeConfirmed, setScopeConfirmed,
          })}
        />
      );
    }
    const { container } = render(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: /stealth/i }));
    expect(screen.getByRole('button', { name: /stealth/i })).toHaveAttribute('aria-pressed', 'true');
    expect(container.querySelector('[data-profile-custom="inactive"]')).not.toBeNull();
    expect(screen.getByText(/Gentle: common well-known ports 1–1024, only 10 workers/)).toBeInTheDocument();
    // Applied values are visible in the editable fields.
    const numbers = container.querySelectorAll('input[type="number"]');
    expect(numbers[0]).toHaveValue(1);
    expect(numbers[1]).toHaveValue(1024);
    expect(numbers[2]).toHaveValue(10);
    expect(numbers[3]).toHaveValue(3000);

    // Editing workers switches to Custom but keeps the other values.
    fireEvent.change(numbers[2], { target: { value: '25' } });
    expect(screen.getByRole('button', { name: /stealth/i })).toHaveAttribute('aria-pressed', 'false');
    expect(container.querySelector('[data-profile-custom="active"]')).not.toBeNull();
    expect(screen.getByText(/Custom · စိတ်ကြိုက်: ports 1–1024, 25 workers, 3000 ms timeout/)).toBeInTheDocument();
    expect(numbers[1]).toHaveValue(1024);
    expect(numbers[3]).toHaveValue(3000);
  });

  it('disables profile buttons while scanning', () => {
    render(<ScannerTab {...makeProps({ isScanning: true })} />);
    expect(screen.getByRole('button', { name: /quick/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /stealth/i })).toBeDisabled();
  });
});
