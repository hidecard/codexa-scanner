import { describe, it, expect } from 'vitest';
import {
  PORT_SCAN_PRESETS,
  WEB_AUDIT_PRESETS,
  matchPortScanPreset,
  matchWebAuditPreset,
} from './presets';

const port = (id: string) => PORT_SCAN_PRESETS.find((p) => p.id === id)!;
const web = (id: string) => WEB_AUDIT_PRESETS.find((p) => p.id === id)!;

describe('port scan presets', () => {
  it('offers exactly Quick, Full and Stealth with bilingual labels', () => {
    expect(PORT_SCAN_PRESETS.map((p) => p.id)).toEqual(['quick', 'full', 'stealth']);
    for (const preset of PORT_SCAN_PRESETS) {
      expect(preset.labelEn.length).toBeGreaterThan(0);
      expect(preset.labelMy.length).toBeGreaterThan(0);
      expect(preset.summaryEn).toContain(String(preset.workers));
      expect(preset.summaryMy.length).toBeGreaterThan(0);
    }
  });

  it('keeps every value inside the enforced scan limits', () => {
    for (const preset of PORT_SCAN_PRESETS) {
      expect(preset.startPort).toBeGreaterThanOrEqual(1);
      expect(preset.endPort).toBeLessThanOrEqual(65535);
      expect(preset.startPort).toBeLessThanOrEqual(preset.endPort);
      expect(preset.workers).toBeGreaterThanOrEqual(1);
      expect(preset.workers).toBeLessThanOrEqual(512);
      expect(preset.timeoutMs).toBeGreaterThanOrEqual(1);
      expect(preset.timeoutMs).toBeLessThanOrEqual(30000);
    }
  });

  it('is Quick = top ports/fast, Full = widest, Stealth = gentle/common ports', () => {
    expect(port('quick')).toMatchObject({ startPort: 1, endPort: 1000, workers: 200, timeoutMs: 500 });
    expect(port('full')).toMatchObject({ startPort: 1, endPort: 65535, workers: 256, timeoutMs: 800 });
    expect(port('stealth')).toMatchObject({ startPort: 1, endPort: 1024, workers: 10, timeoutMs: 3000 });
    // Stealth is the gentlest, Full the widest, Quick the shortest timeout.
    expect(port('stealth').workers).toBeLessThan(port('quick').workers);
    expect(port('stealth').timeoutMs).toBeGreaterThan(port('full').timeoutMs);
    expect(port('full').endPort).toBeGreaterThan(port('stealth').endPort);
    expect(port('quick').timeoutMs).toBeLessThan(port('full').timeoutMs);
  });

  it('matches a preset only on exact values, otherwise Custom', () => {
    for (const preset of PORT_SCAN_PRESETS) {
      expect(matchPortScanPreset(preset)).toBe(preset.id);
    }
    // App defaults (1-1024, 200 workers, 800 ms) are not a preset.
    expect(matchPortScanPreset({ startPort: 1, endPort: 1024, workers: 200, timeoutMs: 800 })).toBe('custom');
    // Editing any single covered field switches to Custom.
    const quick = port('quick');
    expect(matchPortScanPreset({ ...quick, workers: quick.workers + 1 })).toBe('custom');
    expect(matchPortScanPreset({ ...quick, timeoutMs: quick.timeoutMs + 1 })).toBe('custom');
    expect(matchPortScanPreset({ ...quick, endPort: quick.endPort + 1 })).toBe('custom');
    expect(matchPortScanPreset({ ...quick, startPort: quick.startPort + 1 })).toBe('custom');
  });
});

describe('web audit presets', () => {
  it('offers exactly Quick, Full and Stealth with bilingual labels', () => {
    expect(WEB_AUDIT_PRESETS.map((p) => p.id)).toEqual(['quick', 'full', 'stealth']);
    for (const preset of WEB_AUDIT_PRESETS) {
      expect(preset.labelEn.length).toBeGreaterThan(0);
      expect(preset.labelMy.length).toBeGreaterThan(0);
      expect(preset.summaryEn.length).toBeGreaterThan(0);
      expect(preset.summaryMy.length).toBeGreaterThan(0);
    }
  });

  it('keeps every value inside the existing option limits', () => {
    for (const preset of WEB_AUDIT_PRESETS) {
      expect(preset.httpThreads).toBeGreaterThanOrEqual(1);
      expect(preset.httpThreads).toBeLessThanOrEqual(20);
      expect(preset.httpDelayMs).toBeGreaterThanOrEqual(0);
      expect(preset.httpDelayMs).toBeLessThanOrEqual(5000);
      expect(preset.httpRps).toBeGreaterThanOrEqual(0);
      expect(preset.httpRps).toBeLessThanOrEqual(50);
      expect(preset.httpJitterMs).toBeGreaterThanOrEqual(0);
      expect(preset.httpJitterMs).toBeLessThanOrEqual(5000);
      // Must be one of the timeout select's options, or it would not show.
      expect([5, 10, 20, 30]).toContain(preset.requestTimeout);
      // No preset is unlimited-rate.
      expect(preset.httpRps).toBeGreaterThan(0);
    }
  });

  it('is Quick = fast, Full = thorough/long timeout, Stealth = gentle', () => {
    expect(web('quick')).toMatchObject({ httpThreads: 10, httpDelayMs: 0, httpRps: 20, httpJitterMs: 0, requestTimeout: 5 });
    expect(web('full')).toMatchObject({ httpThreads: 5, httpDelayMs: 100, httpRps: 10, httpJitterMs: 100, requestTimeout: 30 });
    expect(web('stealth')).toMatchObject({ httpThreads: 1, httpDelayMs: 1000, httpRps: 1, httpJitterMs: 500, requestTimeout: 20 });
    expect(web('stealth').httpThreads).toBeLessThan(web('full').httpThreads);
    expect(web('stealth').httpRps).toBeLessThan(web('quick').httpRps);
    expect(web('stealth').httpDelayMs).toBeGreaterThan(web('full').httpDelayMs);
    expect(web('full').requestTimeout).toBeGreaterThan(web('stealth').requestTimeout);
    expect(web('quick').requestTimeout).toBeLessThan(web('full').requestTimeout);
  });

  it('matches a preset only on exact values, otherwise Custom', () => {
    for (const preset of WEB_AUDIT_PRESETS) {
      expect(matchWebAuditPreset(preset)).toBe(preset.id);
    }
    // App defaults (10 threads, no delay/RPS/jitter, 10 s) are not a preset.
    expect(matchWebAuditPreset({ httpThreads: 10, httpDelayMs: 0, httpRps: 0, httpJitterMs: 0, requestTimeout: 10 })).toBe('custom');
    const stealth = web('stealth');
    expect(matchWebAuditPreset({ ...stealth, httpThreads: 2 })).toBe('custom');
    expect(matchWebAuditPreset({ ...stealth, httpDelayMs: 0 })).toBe('custom');
    expect(matchWebAuditPreset({ ...stealth, httpRps: 0 })).toBe('custom');
    expect(matchWebAuditPreset({ ...stealth, httpJitterMs: 0 })).toBe('custom');
    expect(matchWebAuditPreset({ ...stealth, requestTimeout: 10 })).toBe('custom');
  });
});
