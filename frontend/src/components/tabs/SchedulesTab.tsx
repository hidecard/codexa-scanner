import React, { useCallback, useEffect, useState } from 'react';
import {
  CreateScheduledScan, ListScheduledScans, DeleteScheduledScan, RunScheduledScan,
  UpdateScheduledScan, SetScheduleAlertMode, GetAlertSettings, SaveAlertSettings,
  SendTelegramTest, SendDiscordTest, GetEncryptionStatus,
} from '../../../wailsjs/go/main/App';
import { ActiveTab } from '../../lib/nav';
import { EmptyState, Icon, Spinner } from '../ui';

export interface ScheduledScan {
  id: number; workspaceId: number; name: string; enabled: boolean;
  scanTypes: string[]; targets: string[]; scheduleCron: string;
  alertMode: string; lastGrade?: string; lastRisk?: number;
  lastRunAt?: string; nextRunAt?: string;
}

const INTERVALS = [
  { label: 'Every hour', cron: '0 * * * *' },
  { label: 'Every 6 hours', cron: '0 */6 * * *' },
  { label: 'Daily (02:00 UTC)', cron: '0 2 * * *' },
  { label: 'Weekly (Mon 02:00 UTC)', cron: '0 2 * * 1' },
];

const L = {
  en: {
    title: 'Scheduled Re-scans', sub: 'Automatically re-audit targets while the app is running, and get a Telegram/Discord alert only when results worsen (grade drop, risk increase, or new High/Critical findings). First run is a baseline.',
    notice: 'Authorized use only: schedule scans only for systems you own or have explicit permission to assess. Schedules run only while Codexa Scanner is open.',
    name: 'Name', target: 'Target URL (https://…)', interval: 'Interval', alert: 'Alert', worsening: 'Only when worsening', any: 'Any change', off: 'Off',
    create: 'Create schedule', empty: 'No schedules yet. Create one above (needs a workspace).', workspace: 'Workspace',
    last: 'Last run', next: 'Next run', grade: 'Grade', runNow: 'Run now', del: 'Delete', enabled: 'Enabled',
    tg: 'Telegram alerts', tgHelp: 'Create a bot with @BotFather, send it a message, then paste the bot token and your chat ID. The token is stored only in the local database and never shown again.',
    token: 'Bot token (leave blank to keep saved)', chat: 'Chat ID', discord: 'Discord webhook URL (optional, blank keeps saved)',
    encOn: 'History encryption: ON (AES-256-GCM, key:', encOff: 'History encryption: OFF', save: 'Save alert settings', testTg: 'Send Telegram test', testDc: 'Send Discord test', configured: 'configured', notConfigured: 'not configured',
  },
  my: {
    title: 'အချိန်သတ် ပြန်စစ်ဆေးမှုများ', sub: 'App ဖွင့်ထားချိန်တွင် target များကို အလိုအလျောက် ပြန်စစ်ပြီး ရလဒ် ပိုဆိုးလာမှသာ (grade ကျ၊ risk တက်၊ High/Critical အသစ်) Telegram/Discord alert ပို့မည်။ ပထမအကြိမ်သည် baseline ဖြစ်သည်။',
    notice: 'ခွင့်ပြုထားသော အသုံးပြုမှုသာ: ကိုယ်ပိုင် သို့မဟုတ် ခွင့်ပြုချက်ရထားသော system များကိုသာ schedule လုပ်ပါ။ Codexa Scanner ဖွင့်ထားချိန်တွင်သာ run မည်။',
    name: 'အမည်', target: 'Target URL (https://…)', interval: 'အကြိမ်ရေ', alert: 'Alert', worsening: 'ပိုဆိုးမှသာ', any: 'ပြောင်းလဲမှုတိုင်း', off: 'ပိတ်',
    create: 'Schedule ဖန်တီး', empty: 'Schedule မရှိသေးပါ။ အပေါ်တွင် ဖန်တီးပါ (workspace လိုသည်)။', workspace: 'Workspace',
    last: 'နောက်ဆုံး run', next: 'နောက် run', grade: 'Grade', runNow: 'အခု run', del: 'ဖျက်', enabled: 'ဖွင့်ထား',
    tg: 'Telegram alert များ', tgHelp: '@BotFather ဖြင့် bot ဖန်တီးပြီး message ပို့ပါ၊ ထို့နောက် bot token နှင့် chat ID ထည့်ပါ။ Token ကို local database တွင်သာ သိမ်းပြီး ပြန်မပြပါ။',
    token: 'Bot token (သိမ်းပြီးသား ထားရန် အလွတ်ထား)', chat: 'Chat ID', discord: 'Discord webhook URL (ရွေးချယ်နိုင်)',
    encOn: 'History encryption: ဖွင့်ထား (AES-256-GCM, key:', encOff: 'History encryption: ပိတ်ထား', save: 'Alert setting သိမ်း', testTg: 'Telegram test ပို့', testDc: 'Discord test ပို့', configured: 'သတ်မှတ်ပြီး', notConfigured: 'မသတ်မှတ်ရသေး',
  },
};

export function SchedulesTab({ activeTab, workspaces }: { activeTab: ActiveTab; workspaces: { id: number; name: string }[] }) {
  const [lang, setLang] = useState<'en' | 'my'>('en');
  const t = L[lang];
  const [schedules, setSchedules] = useState<ScheduledScan[]>([]);
  const [workspaceId, setWorkspaceId] = useState<number>(0);
  const [name, setName] = useState('');
  const [target, setTarget] = useState('');
  const [cron, setCron] = useState(INTERVALS[2].cron);
  const [alertMode, setAlertMode] = useState('worsening');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [token, setToken] = useState('');
  const [chatId, setChatId] = useState('');
  const [discord, setDiscord] = useState('');
  const [tgConfigured, setTgConfigured] = useState(false);
  const [dcConfigured, setDcConfigured] = useState(false);
  const [encStatus, setEncStatus] = useState<{ enabled: boolean; keySource: string } | null>(null);
  const [runningId, setRunningId] = useState<number | null>(null);

  const refresh = useCallback(async (ws: number) => {
    if (!ws) { setSchedules([]); return; }
    try { setSchedules((await ListScheduledScans(ws)) || []); } catch (e: any) { setError(String(e?.message || e)); }
  }, []);

  useEffect(() => {
    if (activeTab !== 'schedules') return;
    const ws = workspaceId || workspaces[0]?.id || 0;
    if (ws && ws !== workspaceId) setWorkspaceId(ws);
    void refresh(ws);
    GetAlertSettings().then((s: any) => {
      setTgConfigured(!!s?.telegramConfigured); setDcConfigured(!!s?.discordConfigured);
      if (s?.telegramChatId) setChatId(s.telegramChatId);
    }).catch(() => {});
    GetEncryptionStatus().then((s: any) => setEncStatus(s || null)).catch(() => {});
  }, [activeTab, workspaces, workspaceId, refresh]);

  if (activeTab !== 'schedules') return null;

  const create = async () => {
    setError(''); setNotice('');
    try {
      const id = await CreateScheduledScan(workspaceId, name.trim(), ['http'], [target.trim()], cron, '', '');
      await SetScheduleAlertMode(id, alertMode);
      setName(''); setTarget('');
      await refresh(workspaceId);
    } catch (e: any) { setError(String(e?.message || e)); }
  };

  const toggle = async (s: ScheduledScan) => {
    try {
      await UpdateScheduledScan(s.id, s.name, !s.enabled, s.scanTypes, s.targets, s.scheduleCron, '', '');
      await refresh(workspaceId);
    } catch (e: any) { setError(String(e?.message || e)); }
  };

  const inputCls = 'rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500 min-w-0';
  const btnCls = 'rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-40';

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold">{t.title}</h2>
          <div className="flex gap-1 text-xs">
            {(['en', 'my'] as const).map((l) => (
              <button key={l} onClick={() => setLang(l)} aria-pressed={lang === l}
                className={`rounded px-2 py-1 ${lang === l ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300'}`}>
                {l === 'en' ? 'EN' : 'မြန်မာ'}
              </button>
            ))}
          </div>
        </div>
        <p className="text-xs text-slate-400">{t.sub}</p>
        <p className="text-xs text-amber-400">{t.notice}</p>
        {encStatus && (
          <p className="text-xs text-emerald-400">
            {encStatus.enabled ? `${t.encOn} ${encStatus.keySource})` : t.encOff}
          </p>
        )}

        <div className="flex flex-wrap gap-3">
          <select aria-label={t.workspace} value={workspaceId} onChange={(e) => { setWorkspaceId(Number(e.target.value)); void refresh(Number(e.target.value)); }} className={inputCls}>
            {workspaces.length === 0 && <option value={0}>—</option>}
            {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
          </select>
          <input aria-label={t.name} value={name} onChange={(e) => setName(e.target.value)} placeholder={t.name} className={`${inputCls} flex-1 min-w-[140px]`} />
          <input aria-label={t.target} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={t.target} className={`${inputCls} flex-1 min-w-[200px]`} />
          <select aria-label={t.interval} value={cron} onChange={(e) => setCron(e.target.value)} className={inputCls}>
            {INTERVALS.map((i) => <option key={i.cron} value={i.cron}>{i.label}</option>)}
          </select>
          <select aria-label={t.alert} value={alertMode} onChange={(e) => setAlertMode(e.target.value)} className={inputCls}>
            <option value="worsening">{t.worsening}</option>
            <option value="any">{t.any}</option>
            <option value="off">{t.off}</option>
          </select>
          <button onClick={create} disabled={!workspaceId || !name.trim() || !target.trim()} className={btnCls}>{t.create}</button>
        </div>
        {error && <p role="alert" className="flex items-start gap-2 rounded-xl border border-rose-800/70 bg-rose-950/50 px-3 py-2.5 text-[13px] text-rose-200"><Icon name="alert" size={15} className="mt-0.5 shrink-0" />{error}</p>}
        {notice && <p role="status" className="flex items-start gap-2 rounded-xl border border-emerald-800/70 bg-emerald-950/50 px-3 py-2.5 text-[13px] text-emerald-200"><Icon name="check" size={15} className="mt-0.5 shrink-0" />{notice}</p>}

        {schedules.length === 0 ? (
          <EmptyState icon="schedules" title={t.empty} hint={lang === 'my' ? 'Target နဲ့ interval ရွေးပြီး အပေါ်မှာ schedule ဖန်တီးပါ။' : 'Pick a target and interval above — alerts fire only when results worsen.'} />
        ) : (
          <div className="space-y-2">
            {schedules.map((s) => (
              <div key={s.id} className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="min-w-0 text-sm">
                  <div className="font-semibold truncate">{s.name} <span className="text-slate-500 font-normal">· {s.targets?.join(', ')}</span></div>
                  <div className="text-xs text-slate-400">
                    {INTERVALS.find((i) => i.cron === s.scheduleCron)?.label || s.scheduleCron}
                    {' · '}{t.alert}: {s.alertMode || 'worsening'}
                    {s.lastGrade ? ` · ${t.grade} ${s.lastGrade} (${s.lastRisk ?? '—'}/100)` : ''}
                    {' · '}{t.last}: {s.lastRunAt ? new Date(s.lastRunAt).toLocaleString() : '—'}
                    {' · '}{t.next}: {s.nextRunAt ? new Date(s.nextRunAt).toLocaleString() : '—'}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label className="flex items-center gap-1 text-slate-300">
                    <input type="checkbox" checked={s.enabled} onChange={() => void toggle(s)} /> {t.enabled}
                  </label>
                  <button className="rounded-lg bg-slate-800 px-3 py-1.5 text-slate-200 hover:bg-slate-700 disabled:opacity-50" disabled={runningId === s.id}
                    onClick={async () => { setRunningId(s.id); setError(''); setNotice(''); try { const r: any = await RunScheduledScan(s.id); setNotice(r?.alertFired ? 'Alert sent.' : 'Run complete — no alert (unchanged or baseline).'); await refresh(workspaceId); } catch (e: any) { setError(String(e?.message || e)); } finally { setRunningId(null); } }}>
                    {runningId === s.id ? <Spinner label={t.runNow} /> : t.runNow}
                  </button>
                  <button className="rounded bg-rose-900 px-3 py-1.5 text-rose-200 hover:bg-rose-800"
                    onClick={async () => { await DeleteScheduledScan(s.id); await refresh(workspaceId); }}>
                    {t.del}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
        <h3 className="text-sm font-bold">{t.tg} <span className="text-xs font-normal text-slate-400">({tgConfigured ? t.configured : t.notConfigured})</span></h3>
        <p className="text-xs text-slate-400">{t.tgHelp}</p>
        <div className="flex flex-wrap gap-3">
          <input aria-label={t.token} type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder={t.token} className={`${inputCls} flex-1 min-w-[220px]`} autoComplete="off" />
          <input aria-label={t.chat} value={chatId} onChange={(e) => setChatId(e.target.value)} placeholder={t.chat} className={`${inputCls} min-w-[140px]`} />
          <input aria-label={t.discord} type="password" value={discord} onChange={(e) => setDiscord(e.target.value)} placeholder={`${t.discord} (${dcConfigured ? t.configured : t.notConfigured})`} className={`${inputCls} flex-1 min-w-[220px]`} autoComplete="off" />
        </div>
        <div className="flex flex-wrap gap-2">
          <button className={btnCls} onClick={async () => {
            try { await SaveAlertSettings(token, chatId, discord); setToken(''); setDiscord(''); const s: any = await GetAlertSettings(); setTgConfigured(!!s?.telegramConfigured); setDcConfigured(!!s?.discordConfigured); setNotice('Saved.'); }
            catch (e: any) { setError(String(e?.message || e)); }
          }}>{t.save}</button>
          <button className="rounded-lg bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
            onClick={async () => { try { await SendTelegramTest(); setNotice('Telegram test sent.'); } catch (e: any) { setError(String(e?.message || e)); } }}>{t.testTg}</button>
          <button className="rounded-lg bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
            onClick={async () => { try { await SendDiscordTest(); setNotice('Discord test sent.'); } catch (e: any) { setError(String(e?.message || e)); } }}>{t.testDc}</button>
        </div>
      </div>
    </div>
  );
}
