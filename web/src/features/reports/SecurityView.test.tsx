import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { login, renderInRouter } from '@/test/tools-fixtures';
import { SecurityView, httpsLink } from './SecurityView';
import type { Finding, ReportResult } from './types';
import type { Security } from './useSecurity';

const forum = login('Old forum', 'sam', 'x', ['forum.example'], {}, { id: 'l1' });
const a = login('Stream A', 'sam', 'x', ['a.example'], {}, { id: 'l2' });
const b = login('Stream B', 'sam', 'x', ['b.example'], {}, { id: 'l3' });

function finding(partial: Partial<Finding> & Pick<Finding, 'kind' | 'itemIds'>): Finding {
  const severity = partial.kind === 'exposed' ? 'critical' : partial.kind === 'noTwoStep' ? 'medium' : 'high';
  return { severity, context: '', id: `${partial.kind}:${partial.itemIds.join(',')}`, detail: {}, ...partial };
}

function result(findings: Finding[], dismissed: string[] = []): ReportResult {
  const counts: ReportResult['counts'] = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  return { findings, counts, dismissed, score: null };
}

function security(over: Partial<Security> = {}): Security {
  return {
    isLoading: false,
    result: result([]),
    failed: false,
    items: new Map([forum, a, b].map((item) => [item.id, item])),
    canWrite: () => true,
    keyIssues: [],
    data: { data: { breaches: [], twoFactor: {}, passkeySites: {} }, breaches: { generated: '2026-12-05', from: 'bundled' }, twoFactor: { generated: null, from: 'bundled' }, passkeys: { generated: null, from: 'bundled' } },
    leakCheck: true,
    confirmation: 'confirmed',
    leakActive: true,
    checking: false,
    checkFailed: false,
    listRefresh: false,
    listsFetch: false,
    listsFromServer: false,
    setLeakCheck: vi.fn(async () => undefined),
    confirmHere: vi.fn(),
    setListRefresh: vi.fn(async () => undefined),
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
});
