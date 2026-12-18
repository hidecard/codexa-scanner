import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { BrowserOpenURL } from '../../wailsjs/runtime/runtime';
import { LessonLink } from './LessonLink';

vi.mock('../../wailsjs/runtime/runtime', () => ({
  BrowserOpenURL: vi.fn(),
}));

describe('LessonLink', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the bilingual label and opens the lesson externally', () => {
    render(<LessonLink findingId="hsts-missing" lang="en" />);
    const btn = screen.getByRole('button', { name: /Learn on AtuThin: Using the HSTS header/ });
    fireEvent.click(btn);
    expect(BrowserOpenURL).toHaveBeenCalledWith('https://www.atuthin.com/apisecurity/08-10/');
  });

  it('renders the Myanmar label when lang is my', () => {
    render(<LessonLink findingId="hsts-missing" lang="my" />);
    expect(screen.getByRole('button', { name: /AtuThin တွင် လေ့လာရန်: HSTS Header အသုံးပြုခြင်း/ })).toBeInTheDocument();
  });

  it('renders nothing for an unmapped finding ID', () => {
    const { container } = render(<LessonLink findingId="no-such-finding" lang="en" />);
    expect(container).toBeEmptyDOMElement();
  });
});
