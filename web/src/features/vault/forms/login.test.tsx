import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import type { VaultItem } from '../vault';
import type { MatchRule } from '../websites';
import { LoginForm, type LoginFormValues, loginDefaults, loginFields } from './login';
import { EMPTY_ENV, FormEnvContext } from './env';
import { newSiteRow, siteProblem, siteRowsOf, sitesFields } from './siteRows';

function login(data: Record<string, unknown>): VaultItem {
  return { id: 'i', owner: 'user:u', kind: 'login', revision: 3, keyVersion: 1, sizes: { ciphertext: 1, itemKey: 1 }, data };
}

function setup(initial = loginDefaults()) {
  const onSubmit = vi.fn();
  renderWithIntl(<LoginForm initial={initial} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
  return { onSubmit, user: userEvent.setup({ delay: null }) };
}

function submitted(onSubmit: ReturnType<typeof vi.fn>): LoginFormValues {
  return onSubmit.mock.calls[0]?.[0] as LoginFormValues;
}

describe('LoginForm for a login whose password its space hides', () => {
  it('shows neither the password nor a hidden field, and saves both as they were', async () => {
    const onSubmit = vi.fn();
    const item = login({ name: 'Wifi', username: 'dock', password: 'hunter2', fields: [{ name: 'PIN', value: '4711', kind: 'hidden' }] });
    const { container } = renderWithIntl(
      <FormEnvContext.Provider value={{ ...EMPTY_ENV, hideSecrets: true }}>
        <LoginForm initial={loginDefaults(item)} editing onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />
      </FormEnvContext.Provider>,
    );
    const user = userEvent.setup({ delay: null });
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate' })).not.toBeInTheDocument();
    expect(screen.getAllByText('Hidden by this space, so it stays as it is.')).toHaveLength(2);
    expect([...container.querySelectorAll('input')].map((input) => input.value).join()).not.toMatch(/hunter2|4711/);
    await user.clear(screen.getByLabelText('Username'));
    await user.type(screen.getByLabelText('Username'), 'dock-2');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const fields = loginFields(submitted(onSubmit), item);
    expect(fields).toMatchObject({ username: 'dock-2', password: 'hunter2', fields: [{ name: 'PIN', value: '4711', kind: 'hidden' }] });
    expect(fields).not.toHaveProperty('passwordChangedAt');
  });
});

describe('LoginForm', () => {
  it('saves a login with a generated password and a website on the base domain', async () => {
    const { onSubmit, user } = setup();
    await user.type(screen.getByLabelText('Name'), 'GitHub');
    await user.type(screen.getByLabelText('Username'), 'sam@example.org');
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    expect(screen.getByText(/20 characters/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Website 1'), 'https://github.com');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const values = submitted(onSubmit);
    expect(values.name).toBe('GitHub');
    expect(values.password).toHaveLength(20);
    expect(values.websites).toMatchObject([{ uri: 'https://github.com', match: 'domain' }]);
  });

  it('refuses a login with no name and a javascript: website', async () => {
    const { onSubmit, user } = setup();
    await user.type(screen.getByLabelText('Website 1'), 'javascript:alert(1)');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('This is required.')).toBeInTheDocument();
    expect(await screen.findByText(/Type a website, like github.com/)).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('adds and removes websites, each with its own rule', async () => {
    const { onSubmit, user } = setup();
    await user.type(screen.getByLabelText('Name'), 'GitHub');
    await user.type(screen.getByLabelText('Website 1'), 'github.com');
    await user.click(screen.getByRole('button', { name: 'Add a website' }));
    await user.type(screen.getByLabelText('Website 2'), 'gist.github.com');
    await user.selectOptions(screen.getByLabelText('Match rule for website 2'), 'Host');
    await user.click(screen.getByRole('button', { name: 'Add a website' }));
    await user.type(screen.getByLabelText('Website 3'), 'https://old.example');
    await user.click(screen.getByRole('button', { name: 'Remove website 3' }));
    expect(screen.queryByLabelText('Website 3')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(submitted(onSubmit).websites).toMatchObject([
      { uri: 'github.com', match: 'domain' },
      { uri: 'gist.github.com', match: 'host' },
    ]);
  });

  it('offers the six rules, and Default only for a website that has it', () => {
    setup(loginDefaults(login({ name: 'Old', urls: ['https://a.example'] })));
    const rule = screen.getByLabelText('Match rule for website 1');
    expect([...rule.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
      'Default',
      'Base domain',
      'Host',
      'Starts with',
      'Exact',
      'Regular expression',
      'Never',
    ]);
  });

  it('refuses a regular expression that does not compile', async () => {
    const { onSubmit, user } = setup();
    await user.type(screen.getByLabelText('Name'), 'Odd');
    await user.selectOptions(screen.getByLabelText('Match rule for website 1'), 'Regular expression');
    await user.type(screen.getByLabelText('Website 1'), '(unclosed');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('That is not a valid regular expression.')).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('puts the show and hide eye inside the password field', async () => {
    const { user } = setup();
    const password = screen.getByLabelText('Password');
    const eye = screen.getByRole('button', { name: 'Show the password' });
    expect(password.parentElement).toBe(eye.parentElement);
    expect(password).toHaveAttribute('type', 'password');
    await user.click(eye);
    expect(password).toHaveAttribute('type', 'text');
  });

  it('sets the length and the characters of the generated password under "Length"', async () => {
    const { user } = setup();
    expect(screen.queryByText('Strength')).not.toBeInTheDocument();
    expect(screen.getByText('20')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('slider', { name: 'Length' }), { target: { value: '32' } });
    expect(screen.getByText('32')).toBeInTheDocument();
    for (const option of ['A to Z', 'a to z', '!@#$%^&*']) await user.click(screen.getByLabelText(option));
    // The last kind of character left can't be turned off.
    expect(screen.getByLabelText('0 to 9')).toBeDisabled();
    expect(screen.getByLabelText('0 to 9')).toBeChecked();
    await user.click(screen.getByLabelText('0 to 9'));
    expect(screen.getByLabelText('0 to 9')).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    const made = (screen.getByLabelText('Password') as HTMLInputElement).value;
    expect(made).toMatch(/^[2-9]{32}$/);
  });
});

describe('the websites of a login', () => {
  it('open as rows: a login with none has one empty row, the others one row each', () => {
    expect(siteRowsOf(null)).toHaveLength(1);
    const rows = siteRowsOf({ uris: [{ uri: 'https://a.example', match: 1 }, { uri: 'b.example' }] });
    expect(rows.map(({ uri, match }) => ({ uri, match }))).toEqual([
      { uri: 'https://a.example', match: 'host' },
      { uri: 'b.example', match: 'default' },
    ]);
  });

  it('are written as uris, urls and websites in step, a regular expression only in uris', () => {
    const fields = sitesFields([
      newSiteRow('https://github.com'),
      newSiteRow('gist.github.com', 'host'),
      newSiteRow('^https://x\\.example/', 'regex'),
      newSiteRow('  '),
    ]);
    expect(fields['uris']).toEqual([
      { uri: 'https://github.com', match: 0 },
      { uri: 'gist.github.com', match: 1 },
      { uri: '^https://x\\.example/', match: 4 },
    ]);
    expect(fields['urls']).toEqual(['https://github.com', 'gist.github.com']);
    expect(fields['websites']).toEqual(['github.com', 'gist.github.com']);
  });

  it('write an empty list of urls and no uris for a login with no website', () => {
    const fields = sitesFields([newSiteRow()]);
    expect(fields['urls']).toEqual([]);
    expect(fields['uris']).toBeUndefined();
    expect(fields['websites']).toBeUndefined();
  });

  it('are checked: a host, a web address and a package name are fine, javascript: and spaces are not', () => {
    const problem = (uri: string, match: MatchRule = 'domain') => siteProblem(newSiteRow(uri, match));
    expect(problem('')).toBeUndefined();
    expect(problem('github.com')).toBeUndefined();
    expect(problem('localhost:8080')).toBeUndefined();
    expect(problem('https://github.com/login')).toBeUndefined();
    expect(problem('androidapp://com.github.android')).toBeUndefined();
    expect(problem('javascript:alert(1)')).toBe('itemForm.websites.bad');
    expect(problem('data:text/html,x')).toBe('itemForm.websites.bad');
    expect(problem('two words')).toBe('itemForm.websites.bad');
    expect(problem('^a+$', 'regex')).toBeUndefined();
    expect(problem('(', 'regex')).toBe('itemForm.websites.badRegex');
  });
});

describe('loginFields', () => {
  it('keeps what other apps wrote, and writes the websites as the form shows them', () => {
    const existing = login({
      name: 'Old',
      username: 'u',
      password: 'p',
      urls: ['https://a.example', 'https://b.example'],
      favorite: true,
      passwordHistory: [{ password: 'x', replacedAt: '2026-01-01T00:00:00Z' }],
    });
    const defaults = loginDefaults(existing);
    expect(defaults).toMatchObject({ name: 'Old', favorite: true });
    expect(defaults.websites.map((row) => row.uri)).toEqual(['https://a.example', 'https://b.example']);
    const websites = [{ ...defaults.websites[0]!, uri: 'https://c.example' }, defaults.websites[1]!];
    const fields = loginFields({ ...defaults, websites, notes: '' }, existing);
    expect(fields['note']).toBeUndefined();
    expect(fields['urls']).toEqual(['https://c.example', 'https://b.example']);
    // The login was kept as urls alone and its websites are still on the default rule: no uris.
    expect('uris' in fields).toBe(false);
    expect(fields['websites']).toBeUndefined();
    expect(fields['notes']).toBeUndefined();
    // What an earlier web vault or an import kept as `passwordHistory` moves to the member the apps read.
    expect(fields['previousPasswords']).toEqual([{ password: 'x', until: Date.parse('2026-01-01T00:00:00Z') }]);
    expect('passwordHistory' in fields && fields['passwordHistory'] === undefined).toBe(true);
  });

  it('keeps the password it replaces, newest first and at most five', () => {
    const previous = [1, 2, 3, 4, 5].map((n) => ({ password: `old${n}`, until: n }));
    const existing = login({ name: 'A', password: 'now', previousPasswords: previous });
    const before = Date.now();
    const fields = loginFields({ ...loginDefaults(existing), password: 'next' }, existing);
    const kept = fields['previousPasswords'] as Array<{ password: string; until: number }>;
    expect(kept.map((entry) => entry.password)).toEqual(['now', 'old5', 'old4', 'old3', 'old2']);
    expect(kept[0]?.until).toBeGreaterThanOrEqual(before);
    // A password taken back leaves the list it is in.
    const back = loginFields({ ...loginDefaults(existing), password: 'old3' }, existing);
    expect((back['previousPasswords'] as Array<{ password: string }>).map((entry) => entry.password)).toEqual([
      'now',
      'old5',
      'old4',
      'old2',
      'old1',
    ]);
    expect('previousPasswords' in loginFields(loginDefaults(existing), existing)).toBe(false);
  });

  it('reads the favourite mark from either member, writes pinned, and takes it off both', () => {
    const fromApp = login({ name: 'A', password: 'p', pinned: true });
    expect(loginDefaults(fromApp).favorite).toBe(true);
    const off = loginFields({ ...loginDefaults(fromApp), favorite: false }, fromApp);
    expect(off['pinned']).toBeUndefined();
    expect('pinned' in off).toBe(true);
    const older = login({ name: 'B', password: 'p', favorite: true });
    const kept = loginFields(loginDefaults(older), older);
    expect(kept['pinned']).toBe(true);
    expect('favorite' in kept && kept['favorite'] === undefined).toBe(true);
  });

  it('keeps the note where the apps keep it, and moves over one written as notes', () => {
    const fromApp = login({ name: 'A', password: 'p', note: 'from the phone' });
    expect(loginDefaults(fromApp).notes).toBe('from the phone');
    const older = login({ name: 'B', password: 'p', notes: 'from an older web vault' });
    expect(loginDefaults(older).notes).toBe('from an older web vault');
    const fields = loginFields(loginDefaults(older), older);
    expect(fields['note']).toBe('from an older web vault');
    expect('notes' in fields && fields['notes'] === undefined).toBe(true);
  });

  it('writes uris once a website has a rule of its own, and websites when the body had them', () => {
    const plain = login({ name: 'P', urls: ['https://a.example'], websites: ['a.example'] });
    const kept = loginFields(loginDefaults(plain), plain);
    expect(kept['urls']).toEqual(['https://a.example']);
    expect(kept['websites']).toEqual(['a.example']);
    expect('uris' in kept).toBe(false);

    const defaults = loginDefaults(plain);
    const withRule = loginFields({ ...defaults, websites: [{ ...defaults.websites[0]!, match: 'host' }] }, plain);
    expect(withRule['uris']).toEqual([{ uri: 'https://a.example', match: 1 }]);

    const ruled = login({ name: 'R', uris: [{ uri: 'https://a.example' }] });
    expect(loginFields(loginDefaults(ruled), ruled)['uris']).toEqual([{ uri: 'https://a.example' }]);
  });

  it('dates a new login with addedAt and passwordChangedAt, and a changed password with passwordChangedAt only', () => {
    const before = Date.now();
    const created = loginFields({ ...loginDefaults(), name: 'N', password: 'pw1' });
    expect(created['addedAt']).toBeGreaterThanOrEqual(before);
    expect(created['passwordChangedAt']).toBeGreaterThanOrEqual(before);

    const existing = login({ name: 'Old', password: 'p', addedAt: 5, healthIgnore: { weak: { at: 9, context: '' }, unsecured: { at: 9, context: '' } } });
    const changed = loginFields({ ...loginDefaults(existing), password: 'q' }, existing);
    expect('addedAt' in changed).toBe(false);
    expect(changed['passwordChangedAt']).toBeGreaterThanOrEqual(before);
    expect(changed['healthIgnore']).toEqual({ unsecured: { at: 9, context: '' } });

    const same = loginFields(loginDefaults(existing), existing);
    expect('passwordChangedAt' in same).toBe(false);
    expect('healthIgnore' in same).toBe(false);
  });

  it('writes no fields and no links member for an item that has none, so it stays as it was', () => {
    const existing = login({ name: 'Plain', username: 'u', password: 'p', urls: ['https://a.example'] });
    const fields = loginFields(loginDefaults(existing), existing);
    expect(fields['fields']).toBeUndefined();
    expect(fields['links']).toBeUndefined();
  });
});
