import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import { FindingDrawer, SeverityFilterChips } from './FindingDrawer';

vi.mock('../../../wailsjs/runtime/runtime', () => ({ BrowserOpenURL: vi.fn() }));

beforeEach(() => vi.clearAllMocks());

const guides: Record<string, any> = {
  'csp-missing': {
    title: { en: 'Missing CSP', my: 'CSP မရှိပါ' }, severity: 'medium', priority: 'P1', changeRisk: 'low',
    relatedFindings: ['tls-expiring', 'hsts-missing', 'cookie-secure-missing', 'mystery-finding'],
    references: [], stacks: {},
  },
  'tls-expiring': { title: { en: 'TLS expiring', my: 'TLS သက်တမ်းကုန်တော့မည်' }, severity: 'high', relatedFindings: [], references: [], stacks: {} },
  'hsts-missing': { title: { en: 'Missing HSTS', my: 'HSTS မရှိပါ' }, severity: 'medium', relatedFindings: [], references: [], stacks: {} },
  'cookie-secure-missing': { title: { en: 'Cookie flag', my: 'Cookie flag' }, severity: 'low', relatedFindings: [], references: [], stacks: {} },
  'mystery-finding': { title: { en: 'Mystery', my: 'Mystery' }, severity: 'review', relatedFindings: [], references: [], stacks: {} },
};

function makeProps(overrides: Record<string, unknown> = {}) {
  return {
    detectedTechStack: 'Nginx', findingDrawerHistoryId: null, findingDrawerId: 'csp-missing',
    findingNotes: [], findingTags: [],
    guideList: vi.fn(() => []),
    guideText: vi.fn((_g: unknown, key: string) => `${key} text`),
    handleSetFindingNote: vi.fn(), handleSetFindingTag: vi.fn(),
    lookupGuide: vi.fn((id: string) => guides[id] ?? null),
    newNote: '', newTag: 'verified',
    playbookLang: 'en', playbookStack: 'Nginx', remediationKB: { stacks: ['Nginx'] },
    setFindingDrawerId: vi.fn(), setNewNote: vi.fn(), setNewTag: vi.fn(),
    setPlaybookLang: vi.fn(), setPlaybookStack: vi.fn(), ...overrides,
  } as any;
}

describe('FindingDrawer severity filter (related findings)', () => {
  it('shows All/Critical/High/Medium/Low/Info chips with counts and filters the list', () => {
    render(<FindingDrawer {...makeProps()} />);
    const group = screen.getByRole('group', { name: /filter findings by severity/i });
    // mystery-finding has unknown severity 'review', counted as Info.
    for (const label of ['All (4)', 'Critical (0)', 'High (1)', 'Medium (1)', 'Low (1)', 'Info (1)']) {
      expect(within(group).getByRole('button', { name: label })).toBeInTheDocument();
    }
    expect(within(group).getByRole('button', { name: 'All (4)' })).toHaveAttribute('aria-pressed', 'true');
    for (const id of ['tls-expiring', 'hsts-missing', 'cookie-secure-missing', 'mystery-finding']) {
      expect(screen.getByText(id)).toBeInTheDocument();
    }

    fireEvent.click(within(group).getByRole('button', { name: 'High (1)' }));
    expect(within(group).getByRole('button', { name: 'High (1)' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('tls-expiring')).toBeInTheDocument();
    expect(screen.queryByText('hsts-missing')).not.toBeInTheDocument();
    expect(screen.queryByText('cookie-secure-missing')).not.toBeInTheDocument();

    fireEvent.click(within(group).getByRole('button', { name: 'Critical (0)' }));
    expect(screen.getByText(/No related findings at this severity/)).toBeInTheDocument();
    expect(screen.queryByText('tls-expiring')).not.toBeInTheDocument();

    fireEvent.click(within(group).getByRole('button', { name: 'All (4)' }));
    expect(screen.getByText('hsts-missing')).toBeInTheDocument();
  });

  it('opens the clicked related finding in the drawer', () => {
    const props = makeProps();
    render(<FindingDrawer {...props} />);
    fireEvent.click(screen.getByRole('button', { name: /tls-expiring/ }));
    expect(props.setFindingDrawerId).toHaveBeenCalledWith('tls-expiring');
  });

  it('resets to All when a different finding is opened', () => {
    const { rerender } = render(<FindingDrawer {...makeProps()} />);
    fireEvent.click(screen.getByRole('button', { name: 'High (1)' }));
    expect(screen.queryByText('hsts-missing')).not.toBeInTheDocument();
    rerender(<FindingDrawer {...makeProps({ findingDrawerId: 'hsts-missing' })} />);
    // hsts-missing has no related findings, so no chips; reopening CSP is back at All.
    rerender(<FindingDrawer {...makeProps()} />);
    expect(screen.getByRole('button', { name: 'All (4)' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('hsts-missing')).toBeInTheDocument();
  });

  it('labels chips and the empty state in Myanmar when playbookLang is my', () => {
    render(<FindingDrawer {...makeProps({ playbookLang: 'my' })} />);
    const group = screen.getByRole('group', { name: /ပြင်းထန်မှုအလိုက်/ });
    expect(within(group).getByRole('button', { name: 'အားလုံး (4)' })).toBeInTheDocument();
    expect(within(group).getByRole('button', { name: 'အလွန်ပြင်းထန် (0)' })).toBeInTheDocument();
    expect(within(group).getByRole('button', { name: 'အလယ်အလတ် (1)' })).toBeInTheDocument();
    fireEvent.click(within(group).getByRole('button', { name: 'အလွန်ပြင်းထန် (0)' }));
    expect(screen.getByText(/ဆက်စပ် finding မရှိပါ/)).toBeInTheDocument();
  });

  it('hides chips when there is at most one related finding', () => {
    const single = { ...guides['csp-missing'], relatedFindings: ['hsts-missing'] };
    render(<FindingDrawer {...makeProps({ lookupGuide: vi.fn((id: string) => (id === 'csp-missing' ? single : guides[id] ?? null)) })} />);
    expect(screen.queryByRole('group', { name: /filter findings by severity/i })).not.toBeInTheDocument();
    expect(screen.getByText('hsts-missing')).toBeInTheDocument();
  });
});

describe('SeverityFilterChips (reusable for findings lists / report export)', () => {
  it('reports the selected filter and marks it pressed', () => {
    const onChange = vi.fn();
    render(
      <SeverityFilterChips
        findings={[{ severity: 'critical' }, { severity: 'critical' }, { severity: 'low' }]}
        lang="en"
        value="all"
        onChange={onChange}
      />,
    );
    expect(screen.getByRole('button', { name: 'All (3)' })).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Critical (2)' }));
    expect(onChange).toHaveBeenCalledWith('critical');
  });
});
