import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { login, renderInRouter, vaultItem } from '@/test/tools-fixtures';
import { SecurityView, httpsLink } from './SecurityView';
import { type Finding, type ReportResult, SEVERITY_OF } from './types';
import type { Security } from './useSecurity';

const forum = login('Old forum', 'sam', 'x', ['forum.example'], {}, { id: 'l1' });
const a = login('Stream A', 'sam', 'x', ['a.example'], {}, { id: 'l2' });
const b = login('Stream B', 'sam', 'x', ['b.example'], {}, { id: 'l3' });
const router = login('Router', 'admin', 'x', ['192.168.1.1'], {}, { id: 'l4' });
const card = vaultItem('card', { name: 'Visa', expMonth: 1, expYear: 2026 }, { id: 'c1' });

function finding(partial: Partial<Finding> & Pick<Finding, 'kind' | 'itemIds'>): Finding {
  const severity = SEVERITY_OF[partial.kind];
  return { severity, context: '', id: `${partial.kind}:${partial.itemIds.join(',')}`, detail: {}, ...partial };
}

function result(findings: Finding[], dismissed: string[] = [], score: number | null = null): ReportResult {
  const counts: ReportResult['counts'] = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  return { findings, counts, dismissed, score };
}

function security(over: Partial<Security> = {}): Security {
  return {
    isLoading: false,
    result: result([]),
    failed: false,
    items: new Map([forum, a, b, router, card].map((item) => [item.id, item])),
    canWrite: () => true,
    keyIssues: [],
    data: { data: { breaches: [], twoFactor: {}, passkeySites: {} }, breaches: { generated: '2026-12-05', from: 'bundled' }, twoFactor: { generated: null, from: 'bundled' }, passkeys: { generated: null, from: 'bundled' } },
    leakCheck: true,
    confirmation: 'confirmed',
    leakActive: true,
    checking: false,
    checkFailed: false,
    listRefresh: false,
    oldPasswordDays: 365,
    newHits: 0,
    listsFetch: false,
    listsFromServer: false,
    setLeakCheck: vi.fn(async () => undefined),
    confirmHere: vi.fn(),
    setListRefresh: vi.fn(async () => undefined),
    setOldPasswordDays: vi.fn(async () => undefined),
    dismissNewHits: vi.fn(),
    checkNow: vi.fn(),
    dismiss: vi.fn(async () => undefined),
    restore: vi.fn(async () => undefined),
    switchToHttps: vi.fn(async () => undefined),
    dismissKeyIssue: vi.fn(),
    ...over,
  };
}

const render = (s: Security) => renderInRouter(<SecurityView security={s} emailPanel={<p>email panel</p>} />);

describe('SecurityView', () => {
  it('counts each report and lists its findings with the detail and a way to deal with them', async () => {
    const s = security({
      result: result([
        finding({ kind: 'exposed', itemIds: ['l1'], detail: { count: 1204 } }),
        finding({ kind: 'reused', itemIds: ['l2', 'l3'], detail: { size: 2 } }),
        finding({ kind: 'weak', itemIds: ['l1'], detail: { score: 1, guessesLog10: 4 } }),
        finding({ kind: 'compromisedSite', itemIds: ['l1'], context: '2022-06-06', detail: { breaches: ['Alpha', 'Zed'], breachDate: '2022-06-06' } }),
      ]),
    });
    await render(s);
    expect(screen.getByRole('heading', { name: 'Security reports', level: 1 })).toBeInTheDocument();
    const tile = (label: string) => screen.getByText(label, { selector: 'span' }).closest('.stat') as HTMLElement;
    expect(within(tile('Exposed passwords')).getByText('1')).toBeInTheDocument();
    expect(within(tile('Reused passwords')).getByText('1')).toBeInTheDocument();
    expect(within(tile('Unsecured websites')).getByText('0')).toBeInTheDocument();
    expect(screen.getByText('This password is in Pwned Passwords 1,204 times.')).toBeInTheDocument();
    expect(screen.getByText('2 logins share one password. A breach at one of them exposes the others.')).toBeInTheDocument();
    expect(screen.getByText('Stream A, Stream B')).toBeInTheDocument();
    expect(screen.getByText(/2 breaches of this website since the password was set: Alpha, Zed. The newest was on 2022-06-06./)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Generate one' })).toBeInTheDocument();
    expect(screen.getByText('email panel')).toBeInTheDocument();
  });

  it('dismisses a finding', async () => {
    const f = finding({ kind: 'exposed', itemIds: ['l1'], detail: { count: 3 } });
    const s = security({ result: result([f]) });
    await render(s);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Dismiss: Old forum' }));
    expect(s.dismiss).toHaveBeenCalledWith(f);
  });

  it('says so when a dismissal or a restore fails, and clears it when the next one works', async () => {
    const f = finding({ kind: 'exposed', itemIds: ['l1'], detail: { count: 3 } });
    const dismiss = vi.fn().mockRejectedValueOnce(new Error('403')).mockResolvedValue(undefined);
    const s = security({ result: result([f], ['reused:l2,l3']), dismiss, restore: vi.fn(async () => { throw new Error('500'); }) });
    await render(s);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Dismiss: Old forum' }));
    expect(await screen.findByText('That finding could not be dismissed. Try again.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Dismiss: Old forum' }));
    await waitFor(() => expect(screen.queryByText('That finding could not be dismissed. Try again.')).not.toBeInTheDocument());
    await user.click(screen.getByText('1 dismissed finding'));
    await user.click(screen.getByRole('button', { name: 'Bring back: Stream A, Stream B' }));
    expect(await screen.findByText('That finding could not be brought back. Try again.')).toBeInTheDocument();
  });

  it('offers to switch to https only where the person may change the item', async () => {
    const f = finding({ kind: 'unsecured', itemIds: ['l1'], detail: { uris: ['http://forum.example'] } });
    await render(security({ result: result([f]), canWrite: (item) => item.id !== 'l1' }));
    expect(screen.queryByRole('button', { name: 'Switch to https: Old forum' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Dismiss: Old forum' })).toBeInTheDocument();
  });

  it('lists the dismissed findings and brings one back', async () => {
    const s = security({ result: result([], ['reused:l2,l3']) });
    await render(s);
    await userEvent.setup().click(screen.getByText('1 dismissed finding'));
    await userEvent.setup().click(screen.getByRole('button', { name: 'Bring back: Stream A, Stream B' }));
    expect(s.restore).toHaveBeenCalledWith('reused:l2,l3');
  });

  it('links to two-step documentation only when it is https, and opens it safely', async () => {
    const s = security({
      result: result([
        finding({ kind: 'noTwoStep', itemIds: ['l1'], detail: { domain: 'forum.example', documentation: 'https://docs.example/2fa' } }),
        finding({ kind: 'noTwoStep', itemIds: ['l2'], detail: { domain: 'a.example', documentation: 'http://docs.example/2fa' } }),
        finding({ kind: 'noTwoStep', itemIds: ['l3'], detail: { domain: 'b.example', documentation: 'javascript:alert(1)' } }),
      ]),
    });
    await render(s);
    const links = screen.getAllByRole('link', { name: 'How to set it up' });
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute('href', 'https://docs.example/2fa');
    expect(links[0]).toHaveAttribute('rel', 'noopener noreferrer');
    expect(links[0]).toHaveAttribute('target', '_blank');
    expect(httpsLink('http://x')).toBeUndefined();
    expect(httpsLink(undefined)).toBeUndefined();
  });

  it('asks before it switches an unsecured website to https', async () => {
    const f = finding({ kind: 'unsecured', itemIds: ['l1'], detail: { uris: ['http://forum.example'] } });
    const s = security({ result: result([f]) });
    await render(s);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Switch to https: Old forum' }));
    expect(s.switchToHttps).not.toHaveBeenCalled();
    expect(screen.getByText(/changes the http:\/\/ address of Old forum to https:\/\//)).toBeInTheDocument();
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Switch to https' }));
    expect(s.switchToHttps).toHaveBeenCalledWith(f);
  });

  it('asks, saying what is sent, before the Pwned Passwords switch goes on', async () => {
    const s = security({ leakCheck: false, leakActive: false, confirmation: undefined });
    await render(s);
    const user = userEvent.setup();
    const toggle = screen.getByRole('switch', { name: 'Look passwords up in Pwned Passwords' });
    expect(toggle).not.toBeChecked();
    await user.click(toggle);
    expect(screen.getByText('Check your passwords against known breaches?')).toBeInTheDocument();
    expect(s.setLeakCheck).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Check my passwords' }));
    expect(s.setLeakCheck).toHaveBeenCalledWith(true);
  });

  it('asks on a device the synced setting reached, and sends nothing itself', async () => {
    const s = security({ leakCheck: true, leakActive: false, confirmation: undefined });
    await render(s);
    const user = userEvent.setup();
    expect(screen.getByText('Pwned Passwords is on for this account')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Not on this device' }));
    expect(s.confirmHere).toHaveBeenLastCalledWith(false);
    await user.click(screen.getByRole('button', { name: 'Turn on here' }));
    expect(s.confirmHere).toHaveBeenLastCalledWith(true);
    expect(s.setLeakCheck).not.toHaveBeenCalled();
  });

  it('has Check now only while the check is active, and the attributions of the data', async () => {
    const on = security();
    await render(on);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Check now' }));
    expect(on.checkNow).toHaveBeenCalled();
    expect(screen.getByRole('link', { name: 'Have I Been Pwned (CC BY 4.0)' })).toHaveAttribute('href', 'https://haveibeenpwned.com');
    expect(screen.getByRole('link', { name: '2FA Directory by 2factorauth' })).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('shows the list refresh switch as unavailable when the operator has not turned it on', async () => {
    await render(security({ listsFetch: false }));
    const toggle = screen.getByRole('switch', { name: 'Keep the breach and two-step lists up to date' });
    expect(toggle).toBeDisabled();
    expect(screen.getByText(/operator of this server has not turned on fetching the lists/)).toBeInTheDocument();
  });
  describe('the phase 2 reports', () => {
    const phase2 = [
      finding({ kind: 'old', itemIds: ['l1'], detail: { days: 400 } }),
      finding({ kind: 'expired', itemIds: ['c1'], context: '2026-01-01', detail: { type: 'card' } }),
      finding({ kind: 'expiring', itemIds: ['c1'], context: '2026-01-17', id: 'expiring:c1@2026-01-17', detail: { type: 'passport', days: 12 } }),
      finding({ kind: 'historyReused', itemIds: ['l1'], detail: { with: ['l2', 'l3'] } }),
      finding({ kind: 'passkeyAvailable', itemIds: ['l2'], detail: { domain: 'a.example' } }),
      finding({ kind: 'missingFields', itemIds: ['l3'], detail: { password: true, website: true } }),
      finding({ kind: 'missingFields', itemIds: ['l4'], detail: { password: false, website: true } }),
    ];

    it('counts each new kind, tags its severity and says what is wrong', async () => {
      await render(security({ result: result(phase2) }));
      const tile = (label: string) => screen.getByText(label, { selector: 'span' }).closest('.stat') as HTMLElement;
      expect(within(tile('Old passwords')).getByText('1')).toBeInTheDocument();
      expect(within(tile('Expired items')).getByText('1')).toBeInTheDocument();
      expect(within(tile('Items expiring soon')).getByText('1')).toBeInTheDocument();
      expect(within(tile('Old passwords reused')).getByText('1')).toBeInTheDocument();
      expect(within(tile('Passkeys available')).getByText('1')).toBeInTheDocument();
      expect(within(tile('Logins missing details')).getByText('2')).toBeInTheDocument();
      const section = (name: string) => within(screen.getByRole('region', { name }));
      expect(section('Old passwords (1)').getByText('Medium')).toBeInTheDocument();
      expect(section('Expired items (1)').getByText('Medium')).toBeInTheDocument();
      expect(section('Items expiring soon (1)').getByText('Info')).toBeInTheDocument();
      expect(section('Old passwords reused (1)').getByText('Info')).toBeInTheDocument();
      expect(section('Passkeys available (1)').getByText('Info')).toBeInTheDocument();
      expect(section('Logins missing details (2)').getByText('Info')).toBeInTheDocument();
      expect(screen.getByText('Not changed for 400 days.')).toBeInTheDocument();
      expect(screen.getByText('Card expired on 2026-01-01.')).toBeInTheDocument();
      expect(screen.getByText('Passport expires in 12 days, on 2026-01-17.')).toBeInTheDocument();
      expect(screen.getByText('This password is one that Stream A, Stream B used before.')).toBeInTheDocument();
      expect(screen.getByText('a.example supports passkeys, and you have none saved for it.')).toBeInTheDocument();
      expect(screen.getByText('No password and no website.')).toBeInTheDocument();
      expect(screen.getByText('No website.')).toBeInTheDocument();
    });

    it('says today and tomorrow for an item on its last days', async () => {
      await render(
        security({
          result: result([
            finding({ kind: 'expiring', itemIds: ['c1'], context: '2026-01-17', id: 'expiring:c1@2026-01-17', detail: { type: 'card', days: 0 } }),
            finding({ kind: 'expiring', itemIds: ['l1'], context: '2026-01-18', id: 'expiring:l1@2026-01-18', detail: { type: 'sshKey', days: 1 } }),
          ]),
        }),
      );
      expect(screen.getByText('Card expires today, on 2026-01-17.')).toBeInTheDocument();
      expect(screen.getByText('Key expires tomorrow, on 2026-01-18.')).toBeInTheDocument();
    });

    it('dismisses a card, and brings the dismissal back', async () => {
      const expiring = phase2[2] as Finding;
      const s = security({ result: result([expiring], ['expired:c1@2026-01-01']) });
      await render(s);
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Dismiss: Visa' }));
      expect(s.dismiss).toHaveBeenCalledWith(expiring);
      await user.click(screen.getByText('1 dismissed finding'));
      await user.click(screen.getByRole('button', { name: 'Bring back: Visa' }));
      expect(s.restore).toHaveBeenCalledWith('expired:c1@2026-01-01');
      expect(screen.getByText('Expired items', { selector: '.tag' })).toBeInTheDocument();
    });

    it('opens the item of an expiring finding', async () => {
      await render(security({ result: result([phase2[2] as Finding]) }));
      expect(screen.getByRole('link', { name: 'Open it' })).toBeInTheDocument();
    });
  });

  describe('the score', () => {
    it('shows the ring with the score', async () => {
      await render(security({ result: result([], [], 41) }));
      expect(screen.getByRole('img', { name: 'Security score 41 out of 100' })).toBeInTheDocument();
    });

    it('says there is no score yet when there is none', async () => {
      await render(security({ result: result([], [], null) }));
      expect(screen.getByRole('img', { name: 'No score yet' })).toBeInTheDocument();
    });
  });

  describe('Change on site and Open site', () => {
    it('open the site of a password finding in a new tab, safely, and ask nothing first', async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      try {
        await render(security({ result: result([finding({ kind: 'weak', itemIds: ['l1'], detail: { score: 0 } })]) }));
        const change = screen.getByRole('link', { name: 'Change on site: Old forum' });
        expect(change).toHaveAttribute('href', 'https://forum.example/.well-known/change-password');
        expect(change).toHaveAttribute('target', '_blank');
        expect(change).toHaveAttribute('rel', 'noopener noreferrer');
        const open = screen.getByRole('link', { name: 'Open site: Old forum' });
        expect(open).toHaveAttribute('href', 'https://forum.example/');
        expect(open).toHaveAttribute('target', '_blank');
        expect(open).toHaveAttribute('rel', 'noopener noreferrer');
        expect(fetchSpy).not.toHaveBeenCalled();
      } finally {
        vi.unstubAllGlobals();
      }
    });

    it('are on every password finding, and not on the others', async () => {
      await render(
        security({
          result: result([
            finding({ kind: 'exposed', itemIds: ['l1'], detail: { count: 1 } }),
            finding({ kind: 'compromisedSite', itemIds: ['l2'], context: '2022-01-01', id: 'compromisedSite:l2@2022-01-01', detail: { breaches: ['X'], breachDate: '2022-01-01' } }),
            finding({ kind: 'reused', itemIds: ['l2', 'l3'], detail: { size: 2 } }),
            finding({ kind: 'old', itemIds: ['l3'], detail: { days: 500 } }),
            finding({ kind: 'unsecured', itemIds: ['l1'], detail: { uris: ['http://forum.example'] } }),
            finding({ kind: 'expired', itemIds: ['c1'], context: '2026-01-01', detail: { type: 'card' } }),
          ]),
        }),
      );
      // One pair for each of exposed, compromisedSite and old; two for the reuse group (a.example and b.example).
      expect(screen.getAllByRole('link', { name: /^Change on site/ })).toHaveLength(5);
      expect(screen.getAllByRole('link', { name: /^Open site/ })).toHaveLength(5);
      // The compromised site leads with Stream A, labelled with the login's name.
      const streamA = screen.getAllByRole('link', { name: 'Change on site: Stream A' });
      expect(streamA).toHaveLength(1);
      expect(streamA[0]).toHaveAttribute('href', 'https://a.example/.well-known/change-password');
    });

    it('give a reuse group one pair for each distinct host, labelled with the host', async () => {
      const second = login('Stream A again', 'sam', 'x', ['https://www.a.example/login'], {}, { id: 'l5' });
      const items = new Map([forum, a, b, router, second].map((item) => [item.id, item]));
      await render(security({ items, result: result([finding({ kind: 'reused', itemIds: ['l4', 'l2', 'l5', 'l3'], detail: { size: 4 } })]) }));
      // The router has no public host, and the two Stream A logins share one.
      expect(screen.getAllByRole('link', { name: /^Change on site/ }).map((link) => link.getAttribute('aria-label'))).toEqual([
        'Change on site: a.example',
        'Change on site: b.example',
      ]);
      expect(screen.getByRole('link', { name: 'Open site: a.example' })).toHaveAttribute('href', 'https://a.example/');
      expect(screen.getByRole('link', { name: 'Open site: b.example' })).toHaveAttribute('href', 'https://b.example/');
    });

    it('are left out for a host that is not public', async () => {
      await render(security({ result: result([finding({ kind: 'weak', itemIds: ['l4'], detail: { score: 0 } })]) }));
      expect(screen.getByText('Router')).toBeInTheDocument();
      expect(screen.queryByRole('link', { name: /Change on site/ })).not.toBeInTheDocument();
      expect(screen.queryByRole('link', { name: /Open site/ })).not.toBeInTheDocument();
    });
  });

  describe('the old passwords setting', () => {
    it('offers 3 months, 6 months, 1 year, 2 years and off, and shows the one in force', async () => {
      await render(security({ oldPasswordDays: 365 }));
      const select = screen.getByRole('combobox', { name: 'Flag old passwords' });
      expect(select).toHaveValue('365');
      expect(within(select).getAllByRole('option').map((option) => option.textContent)).toEqual([
        'After 3 months',
        'After 6 months',
        'After 1 year',
        'After 2 years',
        'Off',
      ]);
    });

    it('changes the synced setting, and turns it off with 0', async () => {
      const s = security();
      await render(s);
      const user = userEvent.setup();
      const select = screen.getByRole('combobox', { name: 'Flag old passwords' });
      await user.selectOptions(select, '90');
      expect(s.setOldPasswordDays).toHaveBeenLastCalledWith(90);
      await waitFor(() => expect(select).toBeEnabled());
      await user.selectOptions(select, '0');
      expect(s.setOldPasswordDays).toHaveBeenLastCalledWith(0);
    });

    it('lists a value another client synced, so the select tells the truth', async () => {
      await render(security({ oldPasswordDays: 200 }));
      expect(screen.getByRole('combobox', { name: 'Flag old passwords' })).toHaveValue('200');
      expect(screen.getByRole('option', { name: 'After 200 days' })).toBeInTheDocument();
    });
  });

  describe('the notice of new breaches', () => {
    it('says how many logins a refreshed list hit, naming none, and can be dismissed', async () => {
      const s = security({ newHits: 2 });
      await render(s);
      expect(screen.getByText('2 logins appear in a new breach.')).toBeInTheDocument();
      await userEvent.setup().click(screen.getByRole('button', { name: 'Got it' }));
      expect(s.dismissNewHits).toHaveBeenCalled();
    });

    it('is singular for one, and absent for none', async () => {
      await render(security({ newHits: 1 }));
      expect(screen.getByText('1 login appears in a new breach.')).toBeInTheDocument();
    });

    it('is not there when nothing is new', async () => {
      await render(security({ newHits: 0 }));
      expect(screen.queryByText(/in a new breach/)).not.toBeInTheDocument();
    });
  });
});
