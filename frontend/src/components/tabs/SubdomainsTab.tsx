import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { ActiveTab } from '../../lib/nav';

export interface SubdomainsTabProps {
  activeTab: ActiveTab;
  addSubdomainsToHTTP: (...args: any[]) => any;
  isReconBusy: boolean;
  runSubdomainDiscovery: (...args: any[]) => any;
  setSubdomain: React.Dispatch<React.SetStateAction<string>>;
  setSubdomainWordlist: React.Dispatch<React.SetStateAction<string>>;
  setUseDNSBrute: React.Dispatch<React.SetStateAction<boolean>>;
  subdomain: string;
  subdomainResult: main.SubdomainResult | null;
  subdomainWordlist: string;
  useDNSBrute: boolean;
}

export function SubdomainsTab({ activeTab, addSubdomainsToHTTP, isReconBusy, runSubdomainDiscovery, setSubdomain, setSubdomainWordlist, setUseDNSBrute, subdomain, subdomainResult, subdomainWordlist, useDNSBrute }: SubdomainsTabProps) {
  return (
    <>
      {activeTab === 'subdomains' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Authorized root domain</label>
              <input value={subdomain} onChange={(e) => setSubdomain(e.target.value)} placeholder="example.com" className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={useDNSBrute} onChange={(e) => setUseDNSBrute(e.target.checked)} />
              Also perform bounded DNS wordlist lookups (up to 500 labels)
            </label>
            {useDNSBrute && <textarea rows={4} value={subdomainWordlist} onChange={(e) => setSubdomainWordlist(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono" />}
            <button onClick={runSubdomainDiscovery} disabled={isReconBusy} className="w-full rounded-lg bg-emerald-600 py-2 text-xs font-semibold disabled:bg-slate-700">{isReconBusy ? 'Enumeratingâ€¦' : 'Query Certificate Transparency'}</button>
            <p className="text-[11px] text-slate-500">Passive results come from crt.sh. DNS wordlist checks are optional active queries; use only within authorized scope.</p>
          </div>
          {subdomainResult && <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-3 sm:p-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between"><h2 className="break-all text-sm font-bold">{subdomainResult.names.length} names · {subdomainResult.domain}</h2><button onClick={addSubdomainsToHTTP} disabled={!subdomainResult.names.length} className="min-h-10 rounded-lg border border-slate-700 px-3 py-2 text-xs text-emerald-300 transition hover:bg-slate-800 disabled:opacity-40">Send first 100 to Web Audit</button></div>
            {subdomainResult.errors?.map((e, i) => <p key={i} className="text-xs text-amber-300">{e}</p>)}
            <div className="space-y-1 font-mono text-xs">{subdomainResult.names.map((name) => <div key={name} className="break-all rounded bg-slate-950 px-3 py-1.5 text-slate-200">{name}</div>)}</div>
          </div>}
        </div>
      )}
    </>
  );
}
