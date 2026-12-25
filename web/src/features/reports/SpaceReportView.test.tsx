import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { login, renderInRouter, vaultItem } from '@/test/tools-fixtures';
import { SpaceReportView } from './SpaceReportView';
import { NO_SITE, type SpaceReport, type SiteReport } from './spaceReport';
import { type Finding, SEVERITY_OF } from './types';
import type { SpaceReportPage } from './useSpaceReport';

const SPACE = '11111111-1111-4111-8111-111111111111';
const OWNER = `space:${SPACE}`;
const bank = login('Bank', 'sam', 'x', ['bank.example'], {}, { id: 'l1', owner: OWNER });
const bank2 = login('Bank savings', 'sam', 'x', ['bank.example'], {}, { id: 'l2', owner: OWNER });
const mail = login('Mail', 'sam', 'x', ['mail.example'], {}, { id: 'l3', owner: OWNER });
const card = vaultItem('card', { name: 'Team card' }, { id: 'c1', owner: OWNER });

function finding(kind: Finding['kind'], itemIds: string[], extra: Partial<Finding> = {}): Finding {
  return { kind, severity: SEVERITY_OF[kind], itemIds, context: '', id: `${kind}:${itemIds.join(',')}`, detail: {}, ...extra };
}

const site = (domain: string, findings: Finding[], critical = false): SiteReport => ({
  domain,
  critical,
  findings,
  itemIds: [...new Set(findings.flatMap((f) => f.itemIds))].sort(),
});

const reused = finding('reused', ['l1', 'l2'], { detail: { size: 2 } });
const report: SpaceReport = {
  score: 64,
  bySite: [
    site('mail.example', [finding('exposed', ['l3'], { detail: { count: 5 } })], true),
    site('bank.example', [reused, finding('weak', ['l1'], { detail: { score: 1 } })]),
    site(NO_SITE, [finding('expiring', ['c1'], { detail: { type: 'card', days: 10 }, context: '2026-12-15' })]),
  ],
  counts: { exposed: 1, reused: 1, weak: 1, expiring: 1 },
};

function page(over: Partial<SpaceReportPage> = {}): SpaceReportPage {
  return {
    isLoading: false,
    name: 'Family',
    noAccess: false,
    failed: false,
    report,
    items: new Map([bank, bank2, mail, card].map((item) => [item.id, item])),
    canMark: true,
    criticalSites: ['mail.example'],
    metaFailed: false,
    requests: new Map(),
    mark: vi.fn(async () => 'written' as const),
    ask: vi.fn(async () => 'asked' as const),
    homeOnly: false,
    metaLost: false,
    reset: vi.fn(async () => 'written' as const),
    ...over,
  };
}

const render = (p: SpaceReportPage) => renderInRouter(<SpaceReportView page={p} spaceId={SPACE} />);

describe('SpaceReportView', () => {
  it('shows the score and the sites in the report\'s order, critical first, each with its findings', async () => {
    await render(page());
    expect(screen.getByRole('heading', { level: 1, name: 'Space report' })).toBeInTheDocument();
    expect(screen.getByText(/the items you manage in Family/)).toBeInTheDocument();
    expect(screen.getByText('64')).toBeInTheDocument();
    const headings = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
    expect(headings).toEqual(['mail.example', 'bank.example', 'Items with no website']);

    const mailCard = screen.getByRole('region', { name: 'mail.example' });
    expect(within(mailCard).getByText('Critical site')).toBeInTheDocument();
    expect(within(mailCard).getByText('This password is in Pwned Passwords 5 times.')).toBeInTheDocument();

    const bankCard = screen.getByRole('region', { name: 'bank.example' });
    expect(within(bankCard).queryByText('Critical site')).not.toBeInTheDocument();
    expect(within(bankCard).getByText('2 findings in 2 items')).toBeInTheDocument();
    expect(within(bankCard).getByText(/Bank, Bank savings/)).toBeInTheDocument();
  });

  it('leads back to the space it reports on, by its name', async () => {
    await render(page());
    const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' });
    expect(within(crumbs).getByRole('link', { name: 'Family' })).toHaveAttribute('href', `/spaces/${SPACE}`);
  });

  it('has no star on the group of no site, and says what its card is', async () => {
    await render(page());
    const none = screen.getByRole('region', { name: 'Items with no website' });
    expect(within(none).queryByRole('button', { name: /critical/i })).not.toBeInTheDocument();
    expect(within(none).getByText('Team card', { exact: false })).toBeInTheDocument();
  });

  it('marks a site critical with its star, and unmarks one that is', async () => {
    const p = page();
    await render(p);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Mark bank.example as a critical site' }));
    expect(p.mark).toHaveBeenCalledWith('bank.example', true);
    const star = screen.getByRole('button', { name: 'Stop marking mail.example as a critical site' });
    expect(star).toHaveAttribute('aria-pressed', 'true');
    await user.click(star);
    expect(p.mark).toHaveBeenLastCalledWith('mail.example', false);
  });

  it('gives a member who manages a collection no star, and says only an owner or admin marks sites', async () => {
    await render(page({ canMark: false }));
    expect(screen.queryByRole('button', { name: /critical site/ })).not.toBeInTheDocument();
    expect(screen.getByText('Only an owner or admin of the space can mark a site as critical.')).toBeInTheDocument();
    // The marked site is still shown as critical.
    expect(within(screen.getByRole('region', { name: 'mail.example' })).getByText('Critical site')).toBeInTheDocument();
  });

  it.each([
    ['keys-moved', "The space's keys were replaced. Try again in a moment."],
    ['keys-pending', 'The space is waiting for its keys to be replaced, so nothing can be saved yet.'],
    ['contended', 'Other admins changed the list at the same time. Try again.'],
    ['forbidden', 'Only an owner or admin of the space can change its critical sites.'],
    ['failed', 'The critical sites could not be saved. Try again.'],
  ] as const)('says so when marking ends %s', async (outcome, words) => {
    await render(page({ mark: vi.fn(async () => outcome) }));
    await userEvent.setup().click(screen.getByRole('button', { name: 'Mark bank.example as a critical site' }));
    expect(await screen.findByText(words)).toBeInTheDocument();
  });

  it('says the report data is on the home server when marking is refused as home-only', async () => {
    await render(page({ mark: vi.fn(async () => 'home-only' as const) }));
    await userEvent.setup().click(screen.getByRole('button', { name: 'Mark bank.example as a critical site' }));
    expect(await screen.findByRole('alert')).toHaveTextContent("This space's report data is kept on its home server");
  });

  it('says so, and offers no star and no ask, for a replica of a replicated space', async () => {
    await render(page({ homeOnly: true, criticalSites: [] }));
    expect(screen.getByText(/This space's report data is kept on its home server/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /critical site/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Ask editors/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Only an owner or admin of the space can mark a site as critical.')).not.toBeInTheDocument();
    // The report itself is still the person's own, from the items they hold.
    expect(screen.getByRole('region', { name: 'bank.example' })).toBeInTheDocument();
  });

  it('says the ask is the home server\'s when it is refused as home-only', async () => {
    const p = page({ ask: vi.fn(async () => 'home-only' as const) });
    await render(p);
    await userEvent.setup().click(within(screen.getByRole('region', { name: 'bank.example' })).getAllByRole('button', { name: /Ask editors/ })[0] as HTMLElement);
    expect(await screen.findByRole('alert')).toHaveTextContent("kept on its home server");
  });

  it('says nothing when marking worked', async () => {
    await render(page());
    await userEvent.setup().click(screen.getByRole('button', { name: 'Mark bank.example as a critical site' }));
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
  });

  it('lists a critical site with no finding apart, so it can be unmarked', async () => {
    const p = page({ criticalSites: ['archive.example', 'mail.example'] });
    await render(p);
    const quiet = screen.getByRole('region', { name: 'Critical site with nothing to fix' });
    expect(within(quiet).getByText('archive.example')).toBeInTheDocument();
    await userEvent.setup().click(within(quiet).getByRole('button', { name: 'Stop marking archive.example as a critical site' }));
    expect(p.mark).toHaveBeenCalledWith('archive.example', false);
  });

  it('offers "Ask editors to change the password" on each login of a password finding, and sends it', async () => {
    const p = page();
    await render(p);
    const bankCard = screen.getByRole('region', { name: 'bank.example' });
    // The reused finding names two logins; the weak one names one.
    expect(within(bankCard).getAllByRole('button', { name: /^Ask editors to change the password: / })).toHaveLength(3);
    await userEvent.setup().click(within(bankCard).getAllByRole('button', { name: 'Ask editors to change the password: Bank savings' })[0] as HTMLElement);
    expect(p.ask).toHaveBeenCalledWith('l2');
  });

  it('does not offer it on a card', async () => {
    await render(page());
    const none = screen.getByRole('region', { name: 'Items with no website' });
    expect(within(none).queryByRole('button', { name: /Ask editors/ })).not.toBeInTheDocument();
  });

  it('does not offer it on a finding that is not about a password', async () => {
    const unsecured = page({ report: { score: 80, counts: {}, bySite: [site('bank.example', [finding('unsecured', ['l1'], { detail: { uris: ['http://bank.example'] } })])] } });
    await render(unsecured);
    expect(screen.getByRole('region', { name: 'bank.example' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Ask editors/ })).not.toBeInTheDocument();
  });

  it('shows when a login\'s request was made instead of the button, and says when the ask failed', async () => {
    const requests = new Map([['l3', { itemId: 'l3', requestedAt: 1_764_892_800, requestedBy: 'x' }]]);
    await render(page({ requests, ask: vi.fn(async () => 'failed' as const) }));
    const mailCard = screen.getByRole('region', { name: 'mail.example' });
    expect(within(mailCard).getByText(/^Change requested on /)).toBeInTheDocument();
    expect(within(mailCard).queryByRole('button', { name: /Ask editors/ })).not.toBeInTheDocument();
    await userEvent.setup().click(within(screen.getByRole('region', { name: 'bank.example' })).getAllByRole('button', { name: /Ask editors/ })[0] as HTMLElement);
    expect(await screen.findByText('The request could not be sent. Try again.')).toBeInTheDocument();
  });

  it('says there is nothing to fix for a report with no site', async () => {
    await render(page({ report: { score: 100, bySite: [], counts: {} }, criticalSites: [] }));
    expect(screen.getByText('Nothing to fix in the items you manage in this space.')).toBeInTheDocument();
  });

  it('says when the critical sites could not be read, and when the report could not be worked out', async () => {
    await render(page({ metaFailed: true, failed: true }));
    expect(screen.getByText('The critical sites could not be read, so the report is shown without them.')).toBeInTheDocument();
    expect(screen.getByText('The reports could not be worked out. Reload the page to try again.')).toBeInTheDocument();
  });

  it('says it is loading, and has no report for a person who manages nothing', async () => {
    const view = await render(page({ isLoading: true }));
    expect(screen.getByRole('status')).toHaveTextContent('Opening your vault');
    view.unmount();
    await render(page({ noAccess: true, report: undefined }));
    expect(screen.getByText(/The report of a space is for its owners and admins/)).toBeInTheDocument();
    expect(screen.queryByRole('region')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Family' })).toBeInTheDocument();
  });

  it('links a finding to its first item', async () => {
    await render(page());
    const mailCard = screen.getByRole('region', { name: 'mail.example' });
    expect(within(mailCard).getByRole('link', { name: 'Open' })).toBeInTheDocument();
  });

  describe('critical sites a lost key left unreadable', () => {
    it('tells an owner or admin, offers no star, and resets them only after they agree', async () => {
      const p = page({ metaLost: true, criticalSites: [] });
      await render(p);
      expect(screen.getByText(/can't be read: they were encrypted with an older key/)).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /as a critical site/ })).not.toBeInTheDocument();
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Reset critical sites' }));
      expect(p.reset).not.toHaveBeenCalled();
      const dialog = await screen.findByRole('dialog');
      expect(within(dialog).getByText('Reset the critical sites?')).toBeInTheDocument();
      await user.click(within(dialog).getByRole('button', { name: 'Reset critical sites' }));
      expect(p.reset).toHaveBeenCalledTimes(1);
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    });

    it('keeps the dialog open and says why when the reset did not go through', async () => {
      await render(page({ metaLost: true, reset: vi.fn(async () => 'contended' as const) }));
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Reset critical sites' }));
      const dialog = await screen.findByRole('dialog');
      await user.click(within(dialog).getByRole('button', { name: 'Reset critical sites' }));
      expect(await within(dialog).findByText('Other admins changed the list at the same time. Try again.')).toBeInTheDocument();
    });

    it('tells a member who only manages a collection that an owner or admin can reset them, with no button', async () => {
      await render(page({ metaLost: true, canMark: false }));
      expect(screen.getByText('An owner or admin of the space can reset them.')).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Reset critical sites' })).not.toBeInTheDocument();
    });

    it('says nothing of it for a replica, whose data is the home server\'s', async () => {
      await render(page({ metaLost: true, homeOnly: true }));
      expect(screen.queryByRole('button', { name: 'Reset critical sites' })).not.toBeInTheDocument();
    });
  });
});
