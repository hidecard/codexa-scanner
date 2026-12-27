import { GENERAL_SHORTCUTS, MODULE_SHORTCUTS, SHORTCUTS_TYPING_NOTE } from '../lib/shortcuts';
import { Icon } from './ui';

export interface ShortcutsDialogProps {
  open: boolean;
  onClose: () => void;
}

function KeyChips({ keys }: { keys: string[] }) {
  return (
    <span className="flex shrink-0 items-center gap-1">
      {keys.map((key, index) => (
        <span key={`${key}-${index}`} className="flex items-center gap-1">
          {index > 0 && <span className="text-[10px] text-slate-500">+</span>}
          <span className="cx-kbd">{key}</span>
        </span>
      ))}
    </span>
  );
}

/**
 * Keyboard shortcuts help dialog, opened with `?` (or the sidebar/header
 * button) and closed with `Esc`, the close button, or a backdrop click.
 * Lists every shortcut in English and Myanmar.
 */
export function ShortcutsDialog({ open, onClose }: ShortcutsDialogProps) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-4 pt-[6vh] backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Keyboard shortcuts / ကီးဘုတ် shortcut များ"
        className="cx-fade-in max-h-[88vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start gap-3">
          <div className="min-w-0 flex-1">
            <h2 className="text-base font-bold text-slate-50">Keyboard shortcuts</h2>
            <p className="text-sm text-slate-400">ကီးဘုတ် shortcut များ</p>
          </div>
          <span className="cx-kbd shrink-0">Esc</span>
          <button
            type="button"
            autoFocus
            onClick={onClose}
            aria-label="Close keyboard shortcuts / ကီးဘုတ် shortcut များ ပိတ်ရန်"
            className="shrink-0 rounded-lg border border-slate-700/70 bg-slate-950/60 p-1.5 text-slate-400 hover:border-emerald-700/60 hover:text-white"
          >
            <Icon name="x" size={15} />
          </button>
        </div>

        <h3 className="mt-5 text-[11px] font-bold uppercase tracking-[0.14em] text-slate-500">
          General / အထွေထွေ
        </h3>
        <ul className="mt-2 space-y-1">
          {GENERAL_SHORTCUTS.map((shortcut) => (
            <li
              key={shortcut.en}
              className="flex items-start gap-3 rounded-lg px-2 py-1.5 hover:bg-slate-800/60"
            >
              <KeyChips keys={shortcut.keys} />
              <span className="min-w-0 text-sm text-slate-200">
                {shortcut.en}
                <span className="block text-[13px] text-slate-400">{shortcut.my}</span>
              </span>
            </li>
          ))}
        </ul>

        <h3 className="mt-5 text-[11px] font-bold uppercase tracking-[0.14em] text-slate-500">
          Go to module / Module သို့ သွားရန်
        </h3>
        <ul className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-2">
          {MODULE_SHORTCUTS.map((module) => (
            <li
              key={module.tab}
              className="flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-slate-800/60"
            >
              <span className="flex shrink-0 items-center gap-1.5">
                {module.altDigit !== null && (
                  <>
                    <KeyChips keys={['Alt', String(module.altDigit)]} />
                    <span className="text-[10px] text-slate-500">or</span>
                  </>
                )}
                <span className="flex items-center gap-1">
                  <span className="cx-kbd">g</span>
                  <span className="text-[10px] text-slate-500">then</span>
                  <span className="cx-kbd">{module.letter}</span>
                </span>
              </span>
              <span className="min-w-0 truncate text-sm text-slate-200">
                {module.label}
                <span className="block truncate text-[12px] text-slate-400">{module.label} သို့ သွားရန်</span>
              </span>
            </li>
          ))}
        </ul>

        <p className="mt-5 border-t border-slate-800 pt-3 text-[12px] leading-relaxed text-slate-500">
          {SHORTCUTS_TYPING_NOTE.en}
          <span className="block">{SHORTCUTS_TYPING_NOTE.my}</span>
        </p>
      </div>
    </div>
  );
}
