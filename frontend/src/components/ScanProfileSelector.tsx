import React from 'react';
import {
  CUSTOM_PROFILE_LABEL,
  ScanProfileId,
  ScanProfileLabel,
  ScanProfileSelection,
} from '../lib/presets';

export interface ScanProfileSelectorProps {
  /** Bilingual heading, e.g. "Scan profile · စကင်ပုံစံ". */
  heading: string;
  presets: ScanProfileLabel[];
  /** Derived from the current field values by the parent tab. */
  selection: ScanProfileSelection;
  onSelect: (id: ScanProfileId) => void;
  disabled?: boolean;
  /** Applied-values line, always visible so the user sees what will run. */
  summary: string;
}

/**
 * Quick / Full / Stealth profile picker with a Custom indicator.
 * Custom is not clickable: it lights up when the user edits a field away
 * from the selected preset's values.
 */
export function ScanProfileSelector({ heading, presets, selection, onSelect, disabled, summary }: ScanProfileSelectorProps) {
  const buttonClass = (active: boolean) =>
    `min-h-9 rounded-lg border px-3 py-1.5 text-xs font-semibold transition focus:outline-none focus:ring-2 focus:ring-emerald-500/60 disabled:opacity-40 ${
      active
        ? 'border-emerald-600 bg-emerald-950/60 text-emerald-300'
        : 'border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
    }`;
  return (
    <div>
      <span className="block text-xs text-slate-400 mb-1">{heading}</span>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label={heading}>
        {presets.map((preset) => (
          <button
            key={preset.id}
            type="button"
            disabled={disabled}
            aria-pressed={selection === preset.id}
            onClick={() => onSelect(preset.id)}
            className={buttonClass(selection === preset.id)}
          >
            {preset.labelEn} · {preset.labelMy}
          </button>
        ))}
        <span
          data-profile-custom={selection === 'custom' ? 'active' : 'inactive'}
          className={`${buttonClass(selection === 'custom')} cursor-default`}
        >
          {CUSTOM_PROFILE_LABEL.labelEn} · {CUSTOM_PROFILE_LABEL.labelMy}
        </span>
      </div>
      <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500">{summary}</p>
    </div>
  );
}
