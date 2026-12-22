import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { GuideLang } from '../../lib/nav';
import { LessonLink } from '../LessonLink';
import { Icon } from '../ui';

export interface FindingDrawerProps {
  detectedTechStack: string;
  findingDrawerHistoryId: number | null;
  findingDrawerId: string | null;
  findingNotes: main.FindingNote[];
  findingTags: main.FindingTag[];
  guideList: (...args: any[]) => any;
  guideText: (...args: any[]) => any;
  handleSetFindingNote: (...args: any[]) => any;
  handleSetFindingTag: (...args: any[]) => any;
  lookupGuide: (...args: any[]) => any;
  newNote: string;
  newTag: 'verified' | 'false_positive' | 'needs_review' | 'accepted_risk';
  playbookLang: GuideLang;
  playbookStack: string;
  remediationKB: any | null;
  setFindingDrawerId: React.Dispatch<React.SetStateAction<string | null>>;
  setNewNote: React.Dispatch<React.SetStateAction<string>>;
  setNewTag: React.Dispatch<React.SetStateAction<'verified' | 'false_positive' | 'needs_review' | 'accepted_risk'>>;
  setPlaybookLang: React.Dispatch<React.SetStateAction<GuideLang>>;
  setPlaybookStack: React.Dispatch<React.SetStateAction<string>>;
}

export function FindingDrawer({ detectedTechStack, findingDrawerHistoryId, findingDrawerId, findingNotes, findingTags, guideList, guideText, handleSetFindingNote, handleSetFindingTag, lookupGuide, newNote, newTag, playbookLang, playbookStack, remediationKB, setFindingDrawerId, setNewNote, setNewTag, setPlaybookLang, setPlaybookStack }: FindingDrawerProps) {
  return (
    <>
      {findingDrawerId && (() => {
        const g = lookupGuide(findingDrawerId);
        const stacks: string[] = (remediationKB?.stacks && remediationKB.stacks.length) ? remediationKB.stacks : ['Next.js','Laravel','Express','Nginx','Apache','Supabase'];
        const stackFix = g?.stacks?.[playbookStack] || g?.stacks?.[detectedTechStack] || null;
        return (
          <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-sm" onClick={()=>setFindingDrawerId(null)}>
            <div role="dialog" aria-label="Finding details" className="cx-fade-in h-full w-full max-w-2xl overflow-y-auto border-l border-slate-700 bg-slate-900 p-4 sm:p-6" onClick={(e)=>e.stopPropagation()}>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="font-mono text-[11px] text-emerald-400">{findingDrawerId}</div>
                  <h3 className="text-lg font-bold">{g ? (playbookLang==='my' ? (g.title?.my || g.title?.en) : (g.title?.en || g.title?.my)) : 'Remediation guide'}</h3>
                </div>
                <div className="flex items-center gap-2">
                  <button type="button" onClick={()=>setPlaybookLang('en')} className={`rounded px-2 py-1 text-xs ${playbookLang==='en'?'bg-emerald-600':'bg-slate-800'}`}>EN</button>
                  <button type="button" onClick={()=>setPlaybookLang('my')} className={`rounded px-2 py-1 text-xs ${playbookLang==='my'?'bg-emerald-600':'bg-slate-800'}`}>မြန်မာ</button>
                  <button type="button" onClick={()=>setFindingDrawerId(null)} className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs hover:border-rose-700/60 hover:text-rose-200"><Icon name="x" size={13} />Close</button>
                </div>
              </div>
              <LessonLink findingId={findingDrawerId} lang={playbookLang} className="mt-3 block text-left text-sm text-sky-400 hover:text-sky-300 hover:underline" />
              <section aria-label="Analyst triage" className="mt-4 rounded border border-slate-800 bg-slate-950/50 p-3">
                <h4 className="text-sm font-semibold text-emerald-300">Analyst triage</h4>
                {findingDrawerHistoryId === null ? (
                  <p className="mt-1 text-xs text-slate-500">Open this finding from a saved history record (Asset Tree) to attach a tag or note.</p>
                ) : (
                  <div className="mt-2 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <select aria-label="Finding tag" value={newTag} onChange={(e) => setNewTag(e.target.value as typeof newTag)} className="min-h-10 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs">
                        <option value="verified">Verified</option>
                        <option value="false_positive">False Positive</option>
                        <option value="needs_review">Needs Review</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>
                      <button type="button" onClick={() => void handleSetFindingTag(findingDrawerId, newTag)} className="min-h-10 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500">Save tag</button>
                      {findingTags.filter((t) => t.findingId === findingDrawerId).map((t) => <span key={t.id} className="rounded border border-emerald-800 bg-emerald-950/40 px-2 py-0.5 text-xs text-emerald-300">{t.tag}</span>)}
                    </div>
                    <div className="flex flex-wrap items-start gap-2">
                      <textarea aria-label="Finding note" value={newNote} onChange={(e) => setNewNote(e.target.value)} placeholder="Analyst note…" rows={2} className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs" />
                      <button type="button" disabled={!newNote.trim()} onClick={() => void handleSetFindingNote(findingDrawerId, newNote.trim())} className="min-h-10 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold disabled:opacity-40">Save note</button>
                    </div>
                    {findingNotes.filter((n) => n.findingId === findingDrawerId).map((n) => <p key={n.id} className="rounded bg-slate-900 px-2 py-1 text-xs text-slate-300">{n.note}</p>)}
                  </div>
                )}
              </section>
              {!g ? <p className="mt-4 text-sm text-slate-400">No embedded guide for this finding ID.</p> : (
                <div className="mt-4 space-y-4 text-sm">
                  <section className="rounded border border-slate-800 bg-slate-950/50 p-3"><div className="flex flex-wrap gap-2 text-xs"><span className="rounded bg-rose-950/60 px-2 py-1 text-rose-300">Severity: {g.severity || 'review'}</span><span className="rounded bg-sky-950/60 px-2 py-1 text-sky-300">Priority: {g.priority || 'P2'}</span><span className="rounded bg-amber-950/60 px-2 py-1 text-amber-300">Change risk: {g.changeRisk || 'unknown'}</span></div></section>
                  <section><h4 className="font-semibold text-emerald-300">Mechanism</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'mechanism')}</p></section>
                  <section><h4 className="font-semibold text-emerald-300">Root cause</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'rootCause')}</p></section>
                  <section><h4 className="font-semibold text-rose-300">Potential impact</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'impact')}</p></section>
                  <section><h4 className="font-semibold text-emerald-300">Prerequisites before changing</h4><ul className="mt-1 list-disc pl-5 text-slate-300">{guideList(g,'prerequisites').map((x:string,i:number)=><li key={i}>{x}</li>)}</ul><ul className="mt-2 list-disc pl-5 text-xs text-slate-400">{guideList(g,'implementationNotes').map((x:string,i:number)=><li key={i}>{x}</li>)}</ul></section>
                  <section><h4 className="font-semibold text-emerald-300">Common developer mistakes</h4><ul className="mt-1 list-disc pl-5 text-slate-300">{guideList(g,'commonMistakes').map((x:string,i:number)=><li key={i}>{x}</li>)}</ul></section>
                  <section><h4 className="font-semibold text-emerald-300">Attack scenario</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'attackScenario')}</p></section>
                  <section><h4 className="font-semibold text-emerald-300">Step-by-step safe walkthrough</h4><ol className="mt-1 list-decimal pl-5 text-slate-300">{guideList(g,'attackSteps').map((x:string,i:number)=><li key={i}>{x}</li>)}</ol></section>
                  <section><h4 className="font-semibold text-amber-300">False-positive / scope note</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'falsePositiveNotes')}</p></section>
                  <section><h4 className="font-semibold text-emerald-300">Where to fix</h4><p className="mt-1 whitespace-pre-wrap text-slate-300">{guideText(g,'whereToFix')}</p></section>
                  <section>
                    <div className="flex flex-wrap items-center gap-2"><h4 className="font-semibold text-emerald-300">Stack-specific fix</h4><span className="text-[11px] text-slate-500">Detected: {detectedTechStack}</span></div>
                    <div className="mt-2 flex flex-wrap gap-1">{stacks.map(s=> <button key={s} type="button" onClick={()=>setPlaybookStack(s)} className={`rounded border px-2 py-1 text-xs ${playbookStack===s?'border-emerald-600 bg-emerald-950/40 text-emerald-300':'border-slate-700 text-slate-300'}`}>{s}</button>)}</div>
                    {stackFix ? (
                      <div className="mt-3 space-y-2">
                        <div className="text-xs text-slate-400">Target file/path: <span className="font-mono text-slate-200">{stackFix.file}</span></div>
                        <div className="text-xs text-slate-400">Code location: <span className="text-slate-200">{stackFix.location}</span></div>
                        <div><div className="text-xs font-semibold text-rose-300">Before</div><pre className="mt-1 whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-950 p-2 text-[11px] text-slate-200">{stackFix.before}</pre></div>
                        <div><div className="text-xs font-semibold text-emerald-300">After</div><pre className="mt-1 whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-950 p-2 text-[11px] text-slate-200">{stackFix.after}</pre></div>
                        <div><div className="text-xs font-semibold text-sky-300">Deploy / apply</div><p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">{stackFix.deploy}</p></div>
                        <div><div className="text-xs font-semibold text-sky-300">Verify</div><p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">{stackFix.verify}</p></div>
                        <div><div className="text-xs font-semibold text-amber-300">Rollback / recovery</div><p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">{stackFix.rollback}</p></div>
                      </div>
                    ) : <p className="mt-2 text-xs text-slate-400">No stack-specific snippet available for this stack.</p>}
                  </section>
                  <section><h4 className="font-semibold text-emerald-300">Verification checklist</h4><ol className="mt-1 list-decimal pl-5 text-slate-300">{guideList(g,'verificationSteps').map((x:string,i:number)=><li key={i}>{x}</li>)}</ol></section>
                  {!!g.relatedFindings?.length && <section><h4 className="font-semibold text-emerald-300">Related finding IDs</h4><div className="mt-1 flex flex-wrap gap-1">{g.relatedFindings.map((x:string)=><span key={x} className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300">{x}</span>)}</div></section>}
                  {!!g.references?.length && <section><h4 className="font-semibold text-emerald-300">Further reading</h4><ul className="mt-1 list-disc pl-5 text-slate-300">{g.references.map((x:string,i:number)=><li key={i}>{x}</li>)}</ul></section>}
                </div>
)}
            </div>
          </div>
        );
      })()}

    </>
  );
}
