import React from 'react';
import { BrowserOpenURL } from '../../wailsjs/runtime/runtime';
import { GuideLang } from '../lib/nav';
import { lessonLinkForFinding } from '../lib/lessonLinks';

/** Open an external URL in the system browser (Wails), falling back to a
 *  new tab when running outside the desktop shell (e.g. vite dev). */
export function openExternalURL(url: string) {
  try {
    void BrowserOpenURL(url);
  } catch {
    window.open(url, '_blank', 'noopener,noreferrer');
  }
}

/**
 * "Learn on AtuThin" link for a finding, rendered only when a verified
 * lesson is mapped for that finding ID (see lib/lessonLinks.ts).
 */
export function LessonLink({ findingId, lang, className }: { findingId: string | null | undefined; lang: GuideLang; className?: string }) {
  const link = lessonLinkForFinding(findingId);
  if (!link) return null;
  const label = lang === 'my' ? 'AtuThin တွင် လေ့လာရန်' : 'Learn on AtuThin';
  const title = lang === 'my' ? link.title.my : link.title.en;
  return (
    <button
      type="button"
      onClick={(e) => { e.stopPropagation(); openExternalURL(link.url); }}
      title={link.url}
      className={className ?? 'text-left text-xs text-sky-400 hover:text-sky-300 hover:underline'}
    >
      {label}: {title} ↗
    </button>
  );
}
