import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { ShortcutsDialog } from './ShortcutsDialog';
import { MODULE_SHORTCUTS } from '../lib/shortcuts';

describe('ShortcutsDialog', () => {
  it('renders nothing when closed', () => {
    const { container } = render(<ShortcutsDialog open={false} onClose={vi.fn()} />);
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('renders an accessible dialog listing shortcuts in English and Myanmar', () => {
    render(<ShortcutsDialog open onClose={vi.fn()} />);
    const dialog = screen.getByRole('dialog', { name: /keyboard shortcuts/i });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(screen.getByText('Keyboard shortcuts')).toBeInTheDocument();
    expect(screen.getByText('ကီးဘုတ် shortcut များ')).toBeInTheDocument();
    // General shortcuts, including the existing Ctrl+K palette.
    expect(screen.getByText(/Show or hide this keyboard shortcuts help/)).toBeInTheDocument();
    expect(screen.getByText(/Open or close the command palette/)).toBeInTheDocument();
    expect(screen.getByText(/Close the dialog, command palette, or finding drawer/)).toBeInTheDocument();
    expect(screen.getAllByText('Ctrl').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Esc').length).toBeGreaterThan(0);
    // Every module is listed with its g-letter (and Alt digit where it has one).
    for (const module of MODULE_SHORTCUTS) {
      expect(screen.getAllByText(module.label).length).toBeGreaterThan(0);
      expect(screen.getByText(`${module.label} သို့ သွားရန်`)).toBeInTheDocument();
    }
    expect(screen.getByText(/Shortcuts pause while you are typing/)).toBeInTheDocument();
  });

  it('closes from the close button and from a backdrop click, not a panel click', () => {
    const onClose = vi.fn();
    const { container } = render(<ShortcutsDialog open onClose={onClose} />);

    fireEvent.click(screen.getByRole('dialog'));
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: /close keyboard shortcuts/i }));
    expect(onClose).toHaveBeenCalledTimes(1);

    const backdrop = container.firstElementChild as HTMLElement;
    expect(backdrop.className).toContain('backdrop-blur');
    fireEvent.click(backdrop);
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('focuses the close button when opened', () => {
    render(<ShortcutsDialog open onClose={vi.fn()} />);
    expect(screen.getByRole('button', { name: /close keyboard shortcuts/i })).toHaveFocus();
  });
});
