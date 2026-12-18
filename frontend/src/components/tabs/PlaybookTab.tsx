import React from 'react';
import { ActiveTab } from '../../lib/nav';
import { GuideLang } from '../../lib/nav';
import { LessonLink } from '../LessonLink';

export interface PlaybookTabProps {
  activeTab: ActiveTab;
  detectedTechStack: string;
  guideText: (...args: any[]) => any;
  playbookLang: GuideLang;
  playbookQuery: string;
  remediationKB: any | null;
  setFindingDrawerId: React.Dispatch<React.SetStateAction<string | null>>;
  setPlaybookLang: React.Dispatch<React.SetStateAction<GuideLang>>;
  setPlaybookQuery: React.Dispatch<React.SetStateAction<string>>;
  setPlaybookStack: React.Dispatch<React.SetStateAction<string>>;
}

export function PlaybookTab({ activeTab, detectedTechStack, guideText, playbookLang, playbookQuery, remediationKB, setFindingDrawerId, setPlaybookLang, setPlaybookQuery, setPlaybookStack }: PlaybookTabProps) {
  return (
    <>
      {activeTab === 'playbook' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold">Security Playbook (Bilingual Remediation Guide)</h2>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-400">Language:</span>
                <button type="button" onClick={()=>setPlaybookLang('en')} className={`rounded px-2 py-1 ${playbookLang==='en'?'bg-emerald-600 text-white':'bg-slate-800 text-slate-300'}`}>EN</button>
                <button type="button" onClick={()=>setPlaybookLang('my')} className={`rounded px-2 py-1 ${playbookLang==='my'?'bg-emerald-600 text-white':'bg-slate-800 text-slate-300'}`}>မြန်မာ</button>
              </div>
            </div>
            <p className="text-xs text-slate-400">Embedded remediation knowledge (EN/မြန်မာ) mapped to finding IDs with mechanism, common mistakes, attack scenario, where to fix, and stack-specific before/after/deploy/verify guidance. For authorized remediation only.</p>
            <input value={playbookQuery} onChange={(e)=>setPlaybookQuery(e.target.value)} placeholder="Search finding id or title..." className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
          </div>
          <div className="grid gap-3 lg:grid-cols-2">
            {((remediationKB?.entries || []) as any[]).filter((e:any)=>{
              const q=playbookQuery.toLowerCase().trim(); if(!q) return true;
              return (e.id||'').toLowerCase().includes(q) || (e.title?.en||'').toLowerCase().includes(q) || (e.title?.my||'').includes(playbookQuery);
            }).map((e:any)=>(
              <div key={e.id} className="rounded-xl border border-slate-800 bg-slate-900 p-4 hover:border-emerald-700">
                <button type="button" onClick={()=>{ setFindingDrawerId(e.id); setPlaybookStack(detectedTechStack); }} className="block w-full text-left">
                  <div className="font-mono text-[11px] text-emerald-400">{e.id}</div>
                  <div className="mt-1 text-sm font-semibold">{playbookLang==='my' ? (e.title?.my || e.title?.en) : (e.title?.en || e.title?.my)}</div>
                  <div className="mt-2 line-clamp-3 text-xs text-slate-400">{guideText(e,'mechanism')}</div>
                </button>
                <LessonLink findingId={e.id} lang={playbookLang} className="mt-3 block text-left text-xs text-sky-400 hover:text-sky-300 hover:underline" />
              </div>
            ))}
          </div>
        </div>
      )}

    </>
  );
}
