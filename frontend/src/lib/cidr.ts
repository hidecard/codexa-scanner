import { main } from '../../wailsjs/go/models';

// CIDRSweepResult/CIDRHostResult mirror the Go structs in portscan.go.
// They are only emitted via the 'cidr:sweep-done' Wails event, never
// returned by a bound method, so `wails generate` does not emit them
// into wailsjs/go/models.ts. Field names follow the Go json tags;
// `hosts` is null when Go marshals a nil slice (failed/cancelled sweep),
// and omitempty fields may be absent.
export interface CIDRHostResult {
  ip: string;
  hostname?: string;
  ports?: main.PortFinding[];
  error?: string;
  advisoryMatches?: main.AdvisoryMatch[];
}

export interface CIDRSweepResult {
  cidr: string;
  hosts: CIDRHostResult[] | null;
  error?: string;
  scanned: number;
  liveHosts: number;
}
