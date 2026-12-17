import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface IpTabProps {
  activeTab: ActiveTab;
  ipResult: main.IPInformationResult | null;
  ipTarget: string;
  isReconBusy: boolean;
  runIPInformation: (...args: any[]) => any;
  setIpTarget: React.Dispatch<React.SetStateAction<string>>;
}

export function IpTab({ activeTab, ipResult, ipTarget, isReconBusy, runIPInformation, setIpTarget }: IpTabProps) {
  return (
    <>
      {activeTab === 'ip' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <label className="block text-xs text-slate-400">Authorized IPv4 or IPv6 address</label>
            <input value={ipTarget} onChange={(e) => setIpTarget(e.target.value)} placeholder="8.8.8.8 or 2001:4860:4860::8888" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
            <button onClick={runIPInformation} disabled={isReconBusy} className="w-full rounded-lg bg-emerald-600 py-2 text-xs font-semibold disabled:bg-slate-700">{isReconBusy ? 'Inspecting IPâ€¦' : 'Inspect IP Information'}</button>
            <p className="text-[11px] leading-relaxed text-slate-500">The module shows local address classification, PTR results, and public-IP RDAP registration metadata. It does not provide geolocation or infer an ASN/provider beyond the labeled RDAP response.</p>
          </div>
          {ipResult && <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center gap-2"><h2 className="text-sm font-bold">IP information · {ipResult.ip || ipTarget}</h2>{ipResult.addressClass && <span className="rounded border border-sky-800 bg-sky-950/50 px-2 py-1 text-[11px] text-sky-300">{ipResult.addressClass}</span>}</div>
            {ipResult.errors?.map((error, index) => <p key={index} className="text-xs text-amber-300">{error}</p>)}
            <div className="rounded bg-slate-950 p-3"><div className="mb-1 text-[11px] font-bold text-emerald-300">Reverse DNS (PTR)</div>{ipResult.reverseDns.length ? ipResult.reverseDns.map((name) => <div key={name} className="break-all text-xs text-slate-200">{name}</div>) : <div className="text-xs text-slate-600">No PTR name returned</div>}</div>
            {ipResult.rdap && <div className="rounded bg-slate-950 p-3 text-xs"><div className="mb-1 text-[11px] font-bold text-emerald-300">RDAP registration metadata</div><div>Network handle: {ipResult.rdap.networkHandle || 'unknown'}</div><div>Network name: {ipResult.rdap.name || 'unknown'}</div><div>Registry country field: {ipResult.rdap.country || 'not supplied'}</div><div className="mt-1 text-[11px] text-slate-500">Source: {ipResult.rdap.source}</div></div>}
            <div className="text-[11px] text-slate-500">Sources: {ipResult.sources.join(' · ')}</div>
          </div>}
        </div>
      )}
    </>
  );
}
