import React from 'react';
import { main } from '../../../wailsjs/go/models';
import { GuideLang } from '../../lib/nav';
import {
  SEVERITY_FILTERS,
  SeverityFilter,
  SeverityLike,
  countFindingsBySeverity,
  filterFindingsBySeverity,
  normalizeSeverity,
  severityFilterLabel,
} from '../../lib/severityFilter';
import { LessonLink } from '../LessonLink';
import { Icon } from '../ui';

const SEVERITY_CHIP_ACTIVE: Record<SeverityFilter, string> = {
  all: 'border-emerald-500 bg-emerald-600 text-white',
  critical: 'border-rose-500 bg-rose-950/70 text-rose-200',
  high: 'border-rose-700 bg-rose-950/50 text-rose-300',
  medium: 'border-amber-600 bg-amber-950/60 text-amber-200',
  low: 'border-sky-600 bg-sky-950/60 text-sky-200',
  info: 'border-slate-400 bg-slate-700 text-slate-100',
};

export interface SeverityFilterChipsProps {
  findings: readonly SeverityLike[];
  lang: GuideLang;
  onChange: (filter: SeverityFilter) => void;
  value: SeverityFilter;
}

/**
 * All / Critical / High / Medium / Low / Info chips with per-severity
 * counts. Exported so any findings list (Web Audit results, report export)
 * can reuse the exact same filter UI as the drawer.
 */
export function SeverityFilterChips({ findings, lang, onChange, value }: SeverityFilterChipsProps) {
  const counts = countFindingsBySeverity(findings);
  return (
    <div
      role="group"
      aria-label={lang === 'my' ? 'ပြင်းထန်မှုအလိုက် စစ်ထုတ်ရန်' : 'Filter findings by severity'}
      className="flex flex-wrap gap-1.5"
    >
      {SEVERITY_FILTERS.map((filter) => {
        const active = value === filter;
        return (
          <button
            key={filter}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(filter)}
            className={`min-h-9 rounded-full border px-2.5 py-1 text-xs font-semibold transition ${
              active
                ? SEVERITY_CHIP_ACTIVE[filter]
                : 'border-slate-700 bg-slate-950/60 text-slate-300 hover:border-slate-500 hover:text-slate-100'
            } ${!active && counts[filter] === 0 ? 'opacity-50' : ''}`}
          >
            {severityFilterLabel(filter, lang)} ({counts[filter]})
          </button>
        );
      })}
    </div>
  );
}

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
  // Severity filter for the related-findings list. Keyed by finding id so
  // opening a different finding starts back at All without an effect.
  const [severityState, setSeverityState] = React.useState<{ id: string | null; filter: SeverityFilter }>({ id: findingDrawerId, filter: 'all' });
  if (severityState.id !== findingDrawerId) setSeverityState({ id: findingDrawerId, filter: 'all' });
  const severityFilter: SeverityFilter = severityState.id === findingDrawerId ? severityState.filter : 'all';
  const setSeverityFilter = (filter: SeverityFilter) => setSeverityState({ id: findingDrawerId, filter });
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
                  {!!g.relatedFindings?.length && (() => {
                    const related = (g.relatedFindings as string[]).map((id: string) => {
                      const guide = lookupGuide(id);
                      return { id, severity: normalizeSeverity(guide?.severity), title: guide?.title };
                    });
                    const visibleRelated = filterFindingsBySeverity(related, severityFilter);
                    return (
                      <section>
                        <h4 className="font-semibold text-emerald-300">{playbookLang === 'my' ? 'ဆက်စပ် finding များ' : 'Related finding IDs'}</h4>
                        {related.length > 1 && (
                          <div className="mt-2">
                            <SeverityFilterChips findings={related} lang={playbookLang} value={severityFilter} onChange={setSeverityFilter} />
                          </div>
                        )}
                        {visibleRelated.length ? (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {visibleRelated.map((x) => (
                              <button
                                key={x.id}
                                type="button"
                                title={x.title ? (playbookLang === 'my' ? (x.title.my || x.title.en) : (x.title.en || x.title.my)) : x.id}
                                onClick={() => setFindingDrawerId(x.id)}
                                className="flex min-h-9 items-center gap-1.5 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:border-emerald-700 hover:text-emerald-200"
                              >
                                <span>{x.id}</span>
                                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-300">{severityFilterLabel(x.severity, playbookLang)}</span>
                              </button>
                            ))}
                          </div>
                        ) : (
                          <p className="mt-2 text-xs text-slate-400">
                            {playbookLang === 'my'
                              ? 'ဒီပြင်းထန်မှုအဆင့်မှာ ဆက်စပ် finding မရှိပါ။'
                              : 'No related findings at this severity.'}
                          </p>
                        )}
                      </section>
                    );
                  })()}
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
