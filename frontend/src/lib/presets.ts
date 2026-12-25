// Scan profile presets for the port scanner and the web audit.
//
// A preset only fills the existing form fields; every value stays visible
// and editable afterwards. The active profile is derived from the current
// field values (see match*Preset), so editing any covered field switches
// the selection to Custom automatically, and editing back to a preset's
// exact values selects that preset again. No extra state is stored.
//
// All values stay inside the limits the backend/UI already enforce:
// port scan workers 1-512, timeout 1-30,000 ms, ports 1-65,535;
// web audit concurrency 1-20, delay/jitter 0-5,000 ms, RPS 0-50
// (0 = unlimited), request timeout one of 5/10/20/30 s.

export type ScanProfileId = 'quick' | 'full' | 'stealth';
export type ScanProfileSelection = ScanProfileId | 'custom';

export interface ScanProfileLabel {
  id: ScanProfileId;
  labelEn: string;
  labelMy: string;
  summaryEn: string;
  summaryMy: string;
}

export const CUSTOM_PROFILE_LABEL = { labelEn: 'Custom', labelMy: 'စိတ်ကြိုက်' } as const;

// --- Port scan -------------------------------------------------------------

export interface PortScanValues {
  startPort: number;
  endPort: number;
  workers: number;
  timeoutMs: number;
}

export interface PortScanPreset extends ScanProfileLabel, PortScanValues {}

// The backend scans a contiguous port range (there is no port-list API), so
// "top/common ports" are expressed as the well-known ranges that contain
// them: Quick covers 1-1000, Stealth the common well-known 1-1024 slowly.
export const PORT_SCAN_PRESETS: PortScanPreset[] = [
  {
    id: 'quick',
    labelEn: 'Quick',
    labelMy: 'အမြန်',
    summaryEn: 'Top ports, fast: ports 1–1000, 200 workers, 500 ms timeout.',
    summaryMy: 'အသုံးများသော port များ မြန်မြန်: port 1–1000, worker 200, timeout 500 ms။',
    startPort: 1,
    endPort: 1000,
    workers: 200,
    timeoutMs: 500,
  },
  {
    id: 'full',
    labelEn: 'Full',
    labelMy: 'အပြည့်အစုံ',
    summaryEn: 'Wide: all ports 1–65535, 256 workers, 800 ms timeout. Takes a while.',
    summaryMy: 'အကျယ်ဆုံး: port 1–65535 အားလုံး, worker 256, timeout 800 ms။ အချိန်ကြာနိုင်သည်။',
    startPort: 1,
    endPort: 65535,
    workers: 256,
    timeoutMs: 800,
  },
  {
    id: 'stealth',
    labelEn: 'Stealth',
    labelMy: 'တိတ်တဆိတ်',
    summaryEn: 'Gentle: common well-known ports 1–1024, only 10 workers, long 3000 ms timeout.',
    summaryMy: 'ဖြည်းဖြည်းချင်း: အသုံးများသော port 1–1024, worker 10 သာ, timeout 3000 ms အရှည်။',
    startPort: 1,
    endPort: 1024,
    workers: 10,
    timeoutMs: 3000,
  },
];

export function matchPortScanPreset(values: PortScanValues): ScanProfileSelection {
  const preset = PORT_SCAN_PRESETS.find(
    (p) =>
      p.startPort === values.startPort &&
      p.endPort === values.endPort &&
      p.workers === values.workers &&
      p.timeoutMs === values.timeoutMs,
  );
  return preset ? preset.id : 'custom';
}

// --- Web audit -------------------------------------------------------------

export interface WebAuditValues {
  httpThreads: number;
  httpDelayMs: number;
  httpRps: number;
  httpJitterMs: number;
  /** Seconds; the UI offers 5/10/20/30. Shared with the Path Fuzzer. */
  requestTimeout: number;
}

export interface WebAuditPreset extends ScanProfileLabel, WebAuditValues {}

export const WEB_AUDIT_PRESETS: WebAuditPreset[] = [
  {
    id: 'quick',
    labelEn: 'Quick',
    labelMy: 'အမြန်',
    summaryEn: 'Fast pass: concurrency 10, no delay, RPS cap 20, 5 s timeout.',
    summaryMy: 'မြန်မြန်စစ်: concurrency 10, delay မရှိ, RPS အများဆုံး 20, timeout 5 s။',
    httpThreads: 10,
    httpDelayMs: 0,
    httpRps: 20,
    httpJitterMs: 0,
    requestTimeout: 5,
  },
  {
    id: 'full',
    labelEn: 'Full',
    labelMy: 'အပြည့်အစုံ',
    summaryEn: 'Thorough: concurrency 5, 100 ms delay + jitter, RPS cap 10, long 30 s timeout so slow sites still finish.',
    summaryMy: 'သေချာစစ်: concurrency 5, delay + jitter 100 ms, RPS အများဆုံး 10, timeout 30 s အရှည် (နှေးသော site များပါ ပြီးအောင်)။',
    httpThreads: 5,
    httpDelayMs: 100,
    httpRps: 10,
    httpJitterMs: 100,
    requestTimeout: 30,
  },
  {
    id: 'stealth',
    labelEn: 'Stealth',
    labelMy: 'တိတ်တဆိတ်',
    summaryEn: 'Gentle: concurrency 1, 1000 ms delay, 500 ms jitter, RPS cap 1, 20 s timeout.',
    summaryMy: 'ဖြည်းဖြည်းချင်း: concurrency 1, delay 1000 ms, jitter 500 ms, RPS အများဆုံး 1, timeout 20 s။',
    httpThreads: 1,
    httpDelayMs: 1000,
    httpRps: 1,
    httpJitterMs: 500,
    requestTimeout: 20,
  },
];

export function matchWebAuditPreset(values: WebAuditValues): ScanProfileSelection {
  const preset = WEB_AUDIT_PRESETS.find(
    (p) =>
      p.httpThreads === values.httpThreads &&
      p.httpDelayMs === values.httpDelayMs &&
      p.httpRps === values.httpRps &&
      p.httpJitterMs === values.httpJitterMs &&
      p.requestTimeout === values.requestTimeout,
  );
  return preset ? preset.id : 'custom';
}
