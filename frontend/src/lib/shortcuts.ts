import { ActiveTab, GROUP_ORDER, NAV_GROUPS } from './nav';

/**
 * Keyboard shortcuts for Codexa Scanner.
 *
 * - `?` opens/closes the shortcuts help dialog.
 * - `Ctrl/Cmd+K` opens/closes the command palette (existing behaviour).
 * - `Esc` closes the help dialog, command palette, or finding drawer.
 * - `Alt+1` … `Alt+9` jump to the first nine modules in sidebar order.
 * - `g` then a letter jumps to any module (see MODULE_SHORTCUTS).
 *
 * Plain-key shortcuts (`?`, `g` sequences, `Alt+digit`) never fire while the
 * user is typing in an input, textarea, select, or content-editable area.
 * `Esc` and `Ctrl/Cmd+K` keep working while typing, as before.
 */

export interface ModuleShortcut {
  tab: ActiveTab;
  label: string;
  /** Letter pressed after `g`, e.g. `g` then `h` for History. */
  letter: string;
  /** `Alt+<digit>` for the first nine modules in sidebar order, else null. */
  altDigit: number | null;
}

const GO_LETTERS: Record<ActiveTab, string> = {
  dashboard: 'd',
  subdomains: 's',
  fuzzer: 'f',
  tls: 't',
  dns: 'n',
  ip: 'i',
  analyzer: 'w',
  inspector: 'x',
  scanner: 'p',
  cvefeed: 'c',
  history: 'h',
  assetTree: 'a',
  playbook: 'b',
  workspaces: 'k',
  schedules: 'l',
  import: 'm',
  about: 'o',
};

/** Every module, in sidebar (nav) order, with its shortcut keys. */
export const MODULE_SHORTCUTS: ModuleShortcut[] = GROUP_ORDER
  .flatMap((group) => NAV_GROUPS[group].tabs)
  .map((tab, index) => ({
    tab: tab.id,
    label: tab.label,
    letter: GO_LETTERS[tab.id],
    altDigit: index < 9 ? index + 1 : null,
  }));

export interface GeneralShortcut {
  keys: string[];
  en: string;
  my: string;
}

export const GENERAL_SHORTCUTS: GeneralShortcut[] = [
  {
    keys: ['?'],
    en: 'Show or hide this keyboard shortcuts help',
    my: 'ကီးဘုတ် shortcut အကူအညီကို ပြရန် / ဖျောက်ရန်',
  },
  {
    keys: ['Ctrl', 'K'],
    en: 'Open or close the command palette (Cmd+K on macOS)',
    my: 'Command palette ကို ဖွင့်ရန် / ပိတ်ရန် (macOS တွင် Cmd+K)',
  },
  {
    keys: ['Esc'],
    en: 'Close the dialog, command palette, or finding drawer',
    my: 'Dialog၊ command palette သို့မဟုတ် finding drawer ကို ပိတ်ရန်',
  },
  {
    keys: ['Alt', '1–9'],
    en: 'Go to module 1–9 in sidebar order',
    my: 'Sidebar အစဉ်အတိုင်း module 1–9 သို့ သွားရန်',
  },
  {
    keys: ['g', 'letter'],
    en: 'Go to a module by letter, e.g. g then h for History (full list below)',
    my: 'စာလုံးဖြင့် module သို့ သွားရန်၊ ဥပမာ History အတွက် g ပြီးနောက် h (စာရင်းအပြည့်အစုံ အောက်တွင်)',
  },
];

export const SHORTCUTS_TYPING_NOTE = {
  en: 'Shortcuts pause while you are typing in a text field, so ? and g stay ordinary characters there.',
  my: 'စာရိုက်နေစဉ် shortcut များ ရပ်ထားသောကြောင့် စာသားကွက်ထဲတွင် ? နှင့် g သည် သာမန်စာလုံးများအဖြစ်သာ ရှိသည်။',
};

/** How long after pressing `g` the follow-up letter is accepted. */
export const GO_SEQUENCE_TIMEOUT_MS = 1200;

/** True when the event target is a place the user types into. */
export function isTypingTarget(target: EventTarget | null | undefined): boolean {
  if (!target || typeof target !== 'object') return false;
  const el = target as {
    tagName?: string;
    isContentEditable?: boolean;
    closest?: (selector: string) => { getAttribute: (name: string) => string | null } | null;
  };
  if (el.isContentEditable) return true;
  // Attribute fallback (also covers a child node inside an editable area).
  const editable = el.closest?.('[contenteditable]');
  if (editable && editable.getAttribute('contenteditable') !== 'false') return true;
  const tag = (el.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

export interface ShortcutKeyEvent {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  repeat?: boolean;
  target?: EventTarget | null;
}

export interface ShortcutContext {
  helpOpen?: boolean;
  paletteOpen?: boolean;
  /** True when `g` was just pressed and a module letter is expected. */
  pendingGo?: boolean;
}

export type ShortcutAction =
  | { type: 'toggle-palette' }
  | { type: 'toggle-help' }
  | { type: 'close' }
  | { type: 'arm-go' }
  | { type: 'nav'; tab: ActiveTab };

/**
 * Resolve a keydown to a shortcut action, or null when the key should be
 * left alone (typing, unknown key, modifier combinations we do not own).
 */
export function resolveShortcut(event: ShortcutKeyEvent, context: ShortcutContext = {}): ShortcutAction | null {
  const { key } = event;
  const ctrlOrMeta = Boolean(event.ctrlKey || event.metaKey);

  // Esc and Ctrl/Cmd+K work everywhere, including while typing (as before).
  if (key === 'Escape') return { type: 'close' };
  if (event.repeat) return null;
  if (ctrlOrMeta && key.toLowerCase() === 'k') return { type: 'toggle-palette' };

  // Everything below is a plain-key shortcut: never steal typed characters.
  if (isTypingTarget(event.target)) return null;
  // While the command palette is open only Esc / Ctrl+K (above) apply.
  if (context.paletteOpen) return null;

  if (key === '?' && !ctrlOrMeta && !event.altKey) return { type: 'toggle-help' };

  if (event.altKey && !ctrlOrMeta && /^[1-9]$/.test(key)) {
    const module = MODULE_SHORTCUTS[Number(key) - 1];
    return module ? { type: 'nav', tab: module.tab } : null;
  }

  // While reading the help dialog, `g` sequences stay off; Alt+digit and ?
  // above still work so the dialog never traps the user.
  if (context.helpOpen) return null;
  if (ctrlOrMeta || event.altKey) return null;

  if (context.pendingGo) {
    const module = MODULE_SHORTCUTS.find((m) => m.letter === key.toLowerCase());
    return module ? { type: 'nav', tab: module.tab } : null;
  }
  if (key === 'g') return { type: 'arm-go' };

  return null;
}
