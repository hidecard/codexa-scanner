import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface DnsTabProps {
  activeTab: ActiveTab;
  dnsDomain: string;
  dnsResult: main.DNSIntelligenceResult | null;
  includeRDAP: boolean;
  isReconBusy: boolean;
  runDNSIntelligence: (...args: any[]) => any;
  setDnsDomain: React.Dispatch<React.SetStateAction<string>>;
  setIncludeRDAP: React.Dispatch<React.SetStateAction<boolean>>;
}

export function DnsTab({ activeTab, dnsDomain, dnsResult, includeRDAP, isReconBusy, runDNSIntelligence, setDnsDomain, setIncludeRDAP }: DnsTabProps) {
  return (
    <>
      {activeTab === 'dns' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <label className="block text-xs text-slate-400">Authorized domain</label>
            <input value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} placeholder="example.com" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
            <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={includeRDAP} onChange={(e) => setIncludeRDAP(e.target.checked)} />Include RDAP network/country registration lookups (external request)</label>
            <button onClick={runDNSIntelligence} disabled={isReconBusy} className="w-full rounded-lg bg-emerald-600 py-2 text-xs font-semibold disabled:bg-slate-700">{isReconBusy ? 'Resolving recordsâ€¦' : 'Inspect DNS Records'}</button>
          </div>
          {dnsResult && <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <h2 className="text-sm font-bold">DNS intelligence · {dnsResult.domain}</h2>
            {dnsResult.errors?.map((e, i) => <p key={i} className="text-xs text-amber-300">{e}</p>)}
            {([['A', dnsResult.a], ['AAAA', dnsResult.aaaa], ['MX', dnsResult.mx], ['NS', dnsResult.ns], ['TXT', dnsResult.txt], ['SPF', dnsResult.spf], ['DMARC', dnsResult.dmarc]] as [string, string[]][]).map(([label, values]) => <div key={label} className="rounded bg-slate-950 p-3"><div className="mb-1 text-[11px] font-bold text-emerald-300">{label}</div>{values.length ? values.map((v, i) => <div key={i} className="break-all text-xs text-slate-200">{v}</div>) : <div className="text-xs text-slate-600">No record found</div>}</div>)}
            <div className="rounded bg-slate-950 p-3"><div className="mb-1 text-[11px] font-bold text-emerald-300">Reverse DNS (PTR)</div>{Object.entries(dnsResult.ptr).map(([ip, names]) => <div key={ip} className="text-xs">{ip}: {names.join(', ')}</div>)}</div>
            {dnsResult.rdap?.map((item) => <div key={item.ip} className="rounded bg-slate-950 p-3 text-xs">RDAP {item.ip} · Registry {item.networkHandle || 'unknown'} · {item.name || 'unknown network'} · {item.country || 'country unknown'}</div>)}
          </div>}
        </div>
      )}
    </>
  );
}
