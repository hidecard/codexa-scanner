import { describe, expect, it } from 'vitest';
import { GROUP_ORDER, NAV_GROUPS } from './nav';
import {
  GENERAL_SHORTCUTS,
  MODULE_SHORTCUTS,
  isTypingTarget,
  resolveShortcut,
} from './shortcuts';

function el(tag: string): EventTarget {
  return document.createElement(tag);
}

describe('MODULE_SHORTCUTS', () => {
  it('covers every nav module exactly once, in sidebar order', () => {
    const navTabs = GROUP_ORDER.flatMap((group) => NAV_GROUPS[group].tabs.map((t) => t.id));
    expect(MODULE_SHORTCUTS.map((m) => m.tab)).toEqual(navTabs);
  });

  it('gives every module a unique g-letter', () => {
    const letters = MODULE_SHORTCUTS.map((m) => m.letter);
    expect(new Set(letters).size).toBe(letters.length);
    expect(letters.every((l) => /^[a-z]$/.test(l))).toBe(true);
  });

  it('assigns Alt+1..9 to the first nine modules only', () => {
    expect(MODULE_SHORTCUTS.slice(0, 9).map((m) => m.altDigit)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(MODULE_SHORTCUTS.slice(9).every((m) => m.altDigit === null)).toBe(true);
  });

  it('documents the general shortcuts in English and Myanmar', () => {
    expect(GENERAL_SHORTCUTS.length).toBeGreaterThanOrEqual(5);
    for (const shortcut of GENERAL_SHORTCUTS) {
      expect(shortcut.en.length).toBeGreaterThan(0);
      expect(shortcut.my).toMatch(/[က-႟]/);
    }
    expect(GENERAL_SHORTCUTS[0].keys).toEqual(['?']);
    expect(GENERAL_SHORTCUTS.some((s) => s.keys.join('+') === 'Ctrl+K')).toBe(true);
    expect(GENERAL_SHORTCUTS.some((s) => s.keys.join('+') === 'Esc')).toBe(true);
  });
});

describe('isTypingTarget', () => {
  it('detects inputs, textareas, selects, and content-editable areas', () => {
    expect(isTypingTarget(el('input'))).toBe(true);
    expect(isTypingTarget(el('textarea'))).toBe(true);
    expect(isTypingTarget(el('select'))).toBe(true);
    const editable = document.createElement('div');
    editable.setAttribute('contenteditable', 'true');
    expect(isTypingTarget(editable)).toBe(true);
    const notEditable = document.createElement('div');
    notEditable.setAttribute('contenteditable', 'false');
    expect(isTypingTarget(notEditable)).toBe(false);
  });

  it('rejects non-typing targets', () => {
    expect(isTypingTarget(el('div'))).toBe(false);
    expect(isTypingTarget(el('button'))).toBe(false);
    expect(isTypingTarget(document.body)).toBe(false);
    expect(isTypingTarget(null)).toBe(false);
    expect(isTypingTarget(undefined)).toBe(false);
  });
});

describe('resolveShortcut', () => {
  it('opens help on ? when not typing', () => {
    expect(resolveShortcut({ key: '?', target: el('div') })).toEqual({ type: 'toggle-help' });
    expect(resolveShortcut({ key: '?' })).toEqual({ type: 'toggle-help' });
  });

  it('never steals ? or g while typing', () => {
    for (const tag of ['input', 'textarea', 'select']) {
      expect(resolveShortcut({ key: '?', target: el(tag) })).toBeNull();
      expect(resolveShortcut({ key: 'g', target: el(tag) })).toBeNull();
      expect(resolveShortcut({ key: 'h', target: el(tag) }, { pendingGo: true })).toBeNull();
      expect(resolveShortcut({ key: '1', altKey: true, target: el(tag) })).toBeNull();
    }
  });

  it('keeps Esc and Ctrl/Cmd+K working while typing', () => {
    expect(resolveShortcut({ key: 'Escape', target: el('input') })).toEqual({ type: 'close' });
    expect(resolveShortcut({ key: 'k', ctrlKey: true, target: el('input') })).toEqual({ type: 'toggle-palette' });
    expect(resolveShortcut({ key: 'K', metaKey: true, target: el('textarea') })).toEqual({ type: 'toggle-palette' });
  });

  it('ignores modified ? and plain k', () => {
    expect(resolveShortcut({ key: '?', ctrlKey: true })).toBeNull();
    expect(resolveShortcut({ key: '?', altKey: true })).toBeNull();
    expect(resolveShortcut({ key: 'k' })).toBeNull();
  });

  it('navigates with Alt+1..9 in sidebar order', () => {
    expect(resolveShortcut({ key: '1', altKey: true })).toEqual({ type: 'nav', tab: 'dashboard' });
    expect(resolveShortcut({ key: '2', altKey: true })).toEqual({ type: 'nav', tab: 'subdomains' });
    expect(resolveShortcut({ key: '9', altKey: true })).toEqual({ type: 'nav', tab: 'scanner' });
    expect(resolveShortcut({ key: '0', altKey: true })).toBeNull();
    expect(resolveShortcut({ key: '1' })).toBeNull();
    expect(resolveShortcut({ key: '1', altKey: true, ctrlKey: true })).toBeNull();
  });

  it('arms on g and navigates on the follow-up letter', () => {
    expect(resolveShortcut({ key: 'g', target: el('div') })).toEqual({ type: 'arm-go' });
    expect(resolveShortcut({ key: 'h' }, { pendingGo: true })).toEqual({ type: 'nav', tab: 'history' });
    expect(resolveShortcut({ key: 'p' }, { pendingGo: true })).toEqual({ type: 'nav', tab: 'scanner' });
    expect(resolveShortcut({ key: 'o' }, { pendingGo: true })).toEqual({ type: 'nav', tab: 'about' });
    // Every documented letter resolves to its module.
    for (const module of MODULE_SHORTCUTS) {
      expect(resolveShortcut({ key: module.letter }, { pendingGo: true }))
        .toEqual({ type: 'nav', tab: module.tab });
    }
    expect(resolveShortcut({ key: 'z' }, { pendingGo: true })).toBeNull();
    expect(resolveShortcut({ key: 'h' })).toBeNull();
  });

  it('suppresses plain shortcuts while the command palette is open', () => {
    expect(resolveShortcut({ key: '?' }, { paletteOpen: true })).toBeNull();
    expect(resolveShortcut({ key: 'g' }, { paletteOpen: true })).toBeNull();
    expect(resolveShortcut({ key: '1', altKey: true }, { paletteOpen: true })).toBeNull();
    expect(resolveShortcut({ key: 'Escape' }, { paletteOpen: true })).toEqual({ type: 'close' });
  });

  it('lets ? and Alt+digit work while help is open, but not g sequences', () => {
    expect(resolveShortcut({ key: '?' }, { helpOpen: true })).toEqual({ type: 'toggle-help' });
    expect(resolveShortcut({ key: '3', altKey: true }, { helpOpen: true })).toEqual({ type: 'nav', tab: 'fuzzer' });
    expect(resolveShortcut({ key: 'g' }, { helpOpen: true })).toBeNull();
    expect(resolveShortcut({ key: 'Escape' }, { helpOpen: true })).toEqual({ type: 'close' });
  });

  it('ignores key repeats so holding ? does not flicker the dialog', () => {
    expect(resolveShortcut({ key: '?', repeat: true })).toBeNull();
    expect(resolveShortcut({ key: 'g', repeat: true })).toBeNull();
    expect(resolveShortcut({ key: 'Escape', repeat: true })).toEqual({ type: 'close' });
  });
});
