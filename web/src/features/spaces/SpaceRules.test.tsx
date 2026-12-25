import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ChainPolicies } from '@/crypto/types';
import { NO_CHAIN, NO_RULES } from '@/test/fake-space-crypto';
import { renderWithIntl } from '@/test/render';
import { ME, detail, member, memberView, members, spaceView } from './fixtures';
import { SpaceRules, type SpaceRulesProps } from './SpaceRules';

function loaded(rules: Partial<ChainPolicies> = {}, role: 'owner' | 'admin' | 'member' = 'owner', list = members()) {
  return detail({
    view: spaceView({ me: member(ME, { role }) }),
    members: list,
    trust: { kind: 'verified', view: { ...NO_CHAIN, chained: true, policies: { ...NO_RULES, ...rules } } },
  });
}

function show(over: Partial<SpaceRulesProps> = {}) {
  const onSave = vi.fn<SpaceRulesProps['onSave']>(async () => true);
  const offersSso = vi.fn<SpaceRulesProps['offersSso']>(async () => true);
  renderWithIntl(<SpaceRules detail={loaded()} busy={false} onSave={onSave} offersSso={offersSso} {...over} />);
  return { onSave, offersSso, user: userEvent.setup() };
}

const save = () => screen.getByRole('button', { name: 'Save rules' });
const rule = (name: string) => screen.getByRole('switch', { name });

describe('the rules of a space, for an owner or an admin', () => {
  it('offers every rule that something enforces, each with what it does', () => {
    show();
    expect(screen.getAllByRole('switch').map((s) => s.getAttribute('aria-label'))).toEqual([
      'Require single sign-on',
      'Require two-step sign-in',
      'One space per member',
      'No Sends',
      'Always show email',
      'No export of this space’s items',
      'No sign-in with this space’s passkeys',
    ]);
    expect(rule('No Sends')).toHaveAccessibleDescription(/Members can’t make or change any Send/);
    expect(screen.getByRole('combobox', { name: 'Minimum master password length' })).toHaveValue('0');
    expect(screen.getByRole('combobox', { name: 'Session timeout' })).toHaveValue('0');
    expect(screen.queryByRole('combobox', { name: 'When time is up' })).not.toBeInTheDocument();
    expect(screen.queryByText('Account recovery')).not.toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('saves all the changes at once, and only those, without asking again', async () => {
    const { onSave, offersSso, user } = show({ detail: loaded({ disableExport: true }, 'admin') });
    await user.click(rule('Require two-step sign-in'));
    await user.click(rule('No export of this space’s items'));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Minimum master password length' }), '16 characters');
    await user.selectOptions(screen.getByRole('combobox', { name: 'Session timeout' }), '5 minutes');
    await user.selectOptions(screen.getByRole('combobox', { name: 'When time is up' }), 'Sign out');
    await user.click(save());
    expect(onSave).toHaveBeenCalledExactlyOnceWith({
      twoStep: true,
      disableExport: false,
      masterPassword: { ...NO_RULES.masterPassword, minLength: 16 },
      sessionTimeout: { action: 'log-out', minutes: 5 },
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(offersSso).not.toHaveBeenCalled();
  });

  it('has nothing to save once a rule is put back as it was', async () => {
    const { user } = show();
    await user.click(rule('No Sends'));
    expect(save()).toBeEnabled();
    await user.click(rule('No Sends'));
    expect(save()).toBeDisabled();
  });

  it('keeps the changes and says why when they are not saved', async () => {
    const { user } = show({ onSave: async () => false, error: { id: 'space.error.chainConflict' } });
    await user.click(rule('No Sends'));
    await user.click(save());
    expect(rule('No Sends')).toBeChecked();
    expect(screen.getByText(/changed the space at the same moment/)).toBeInTheDocument();
    expect(save()).toBeEnabled();
  });

  it('keeps a value another client set, and shows account recovery without a control', () => {
    show({
      detail: loaded({ accountRecovery: true, sessionTimeout: { action: 'lock', minutes: 240 } }),
    });
    expect(screen.getByRole('combobox', { name: 'Session timeout' })).toHaveValue('240');
    expect(screen.getByText('Account recovery')).toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: 'Account recovery' })).not.toBeInTheDocument();
  });
});

describe('requiring single sign-on', () => {
  const turnOn = async (user: ReturnType<typeof userEvent.setup>) => {
    await user.click(rule('Require single sign-on'));
    await user.click(save());
  };

  it('says who can only sign in with it, and saves once that is accepted', async () => {
    const { onSave, offersSso, user } = show();
    await turnOn(user);
    const dialog = await screen.findByRole('dialog', { name: 'Require single sign-on?' });
    expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['Theo Grant', 'Lee Wong']);
    // Asked once for each domain, not once for each person.
    expect(offersSso).toHaveBeenCalledOnce();
    expect(onSave).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Require single sign-on' }));
    expect(onSave).toHaveBeenCalledExactlyOnceWith({ requireSso: true });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('names who would be locked out altogether', async () => {
    const list = [...members(), memberView('20000000-0000-4000-8000-000000000004', 'kim@other.test', { name: 'Kim Vale' })];
    const { user } = show({
      detail: loaded({}, 'owner', list),
      offersSso: async (email) => email.endsWith('@example.co'),
    });
    await turnOn(user);
    const dialog = await screen.findByRole('dialog');
    const stranded = within(dialog).getByText(/won’t be able to sign in at all/).nextElementSibling;
    expect(stranded).toHaveTextContent('Kim Vale');
    expect(stranded).not.toHaveTextContent('Lee Wong');
  });

  it('is refused where the server offers single sign-on to nobody here', async () => {
    const { onSave, user } = show({ offersSso: async () => false });
    await turnOn(user);
    expect(await screen.findByRole('alert')).toHaveTextContent('Single sign-on isn’t set up on this server');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(onSave).not.toHaveBeenCalled();
  });

  it('saves nothing when the server can’t be asked', async () => {
    const { onSave, user } = show({
      offersSso: async () => {
        throw new Error('offline');
      },
    });
    await turnOn(user);
    expect(await screen.findByRole('alert')).toHaveTextContent('We couldn’t check');
    expect(onSave).not.toHaveBeenCalled();
  });
});

describe('the rules of a space, for a member', () => {
  it('lists the ones that are on, with nothing to change', () => {
    show({
      detail: loaded(
        { disableExport: true, sessionTimeout: { action: 'log-out', minutes: 5 }, noCardItems: true },
        'member',
      ),
    });
    expect(screen.getAllByRole('listitem').map((li) => li.firstElementChild?.firstElementChild?.textContent)).toEqual([
      'No export of this space’s items',
      'Session timeout',
    ]);
    expect(screen.getByText('5 minutes')).toBeInTheDocument();
    expect(screen.getByText('Sign out')).toBeInTheDocument();
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('says so when none is on', () => {
    show({ detail: loaded({}, 'member') });
    expect(screen.getByText('No rules are on.')).toBeInTheDocument();
  });

  it('is shown nothing for a space whose chain isn’t checked', () => {
    show({ detail: detail() });
    expect(screen.queryByRole('heading', { name: 'Rules' })).not.toBeInTheDocument();
  });
});
