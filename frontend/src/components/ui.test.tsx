import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { EmptyState, Icon, SkeletonRows, Spinner } from './ui';

describe('ui primitives', () => {
  it('renders an svg icon and falls back for unknown names', () => {
    const { container } = render(<><Icon name="scanner" /><Icon name="nope" /></>);
    expect(container.querySelectorAll('svg')).toHaveLength(2);
  });
  it('spinner announces status with label', () => {
    render(<Spinner label="Scanning" />);
    expect(screen.getByRole('status')).toHaveTextContent('Scanning');
  });
  it('empty state shows title, hint and action', () => {
    render(<EmptyState icon="history" title="Nothing here" hint="Run a scan first" action={<button>Go</button>} />);
    expect(screen.getByText('Nothing here')).toBeInTheDocument();
    expect(screen.getByText('Run a scan first')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Go' })).toBeInTheDocument();
  });
  it('skeleton rows render', () => {
    const { container } = render(<SkeletonRows rows={2} />);
    expect(container.querySelectorAll('.skeleton')).toHaveLength(2);
  });
});
