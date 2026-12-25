import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { ApiError } from '@/api/errors';
import type { VaultItem } from './vault';

const ME = '00000000-0000-4000-8000-0000000000aa';
const LOGIN = '00000000-0000-4000-8000-0000000000a1';
const CODE = '00000000-0000-4000-8000-0000000000a2';

const state = vi.hoisted(() => ({
  item: undefined as VaultItem | undefined,
  all: [] as VaultItem[],
  collections: [] as Array<{ spaceId: string; spaceName: string; collectionId: string; collectionName: string }>,
  adminFields: [] as Array<{ id: string; name: string; type: string; kinds: string | string[] }>,
  canWrite: (_item: VaultItem): boolean => true,
  hidesSecrets: (_item: VaultItem): boolean => false,
  trashing: false,
  save: vi.fn(),
  trash: vi.fn(),
  restore: vi.fn(),
  link: vi.fn(),
  move: vi.fn(),
  navigate: vi.fn(),
  backToList: vi.fn(),
  // The change-password requests of the item's space (features/reports/useSpaceRequests.ts).
  requests: new Map<string, { itemId: string; requestedAt: number; requestedBy: string }>(),
  access: undefined as unknown,
  ask: vi.fn(),
  askFailed: false,
  askError: undefined as unknown,
  homeOnly: false,
}));

vi.mock('@/app/services', () => ({
  api: { raw: vi.fn() },
  session: { getState: () => ({ userId: '00000000-0000-4000-8000-0000000000aa' }) },
}));
vi.mock('@/features/reports/useSpaceRequests', () => ({
  useSpaceRequests: () => ({ requests: [...state.requests.values()], byItem: state.requests, isLoading: false, homeOnly: state.homeOnly }),
  useSpaceAccess: () => ({ data: state.access }),
  useAskChangePassword: () => ({ mutate: state.ask, isPending: false, isError: state.askFailed, error: state.askError }),
}));
vi.mock('./backNav', () => ({ useBackToList: () => state.backToList }));
vi.mock('./hooks', () => ({
  useVaultItem: () => ({ item: state.item, isLoading: false }),
  useVault: () => ({ all: state.all }),
  useCanWrite: () => (item: VaultItem) => state.canWrite(item),
  useHidesSecrets: () => (item: VaultItem) => state.hidesSecrets(item),
  useAdminFields: () => state.adminFields,
  itemFiles: { download: vi.fn() },
  useWritableCollections: () => ({ data: state.collections, isPending: false }),
  useVaultActions: () => ({
    save: { mutate: state.save, isPending: false, error: null },
    trash: { mutate: state.trash, isPending: state.trashing, error: null },
    restore: { mutate: state.restore, isPending: false, error: null },
    link: { mutateAsync: state.link },
    move: { mutate: state.move, isPending: false, error: null },
  }),
}));
vi.mock('@tanstack/react-router', async () => {
  const { createElement } = await import('react');
  return {
    getRouteApi: () => ({ useParams: () => ({ itemId: state.item?.id ?? '' }) }),
    useNavigate: () => state.navigate,
    Link: ({
      to,
      params,
      children,
      className,
      onClick,
    }: {
      to: string;
      params?: { itemId: string };
      children: unknown;
      className?: string;
      onClick?: () => void;
    }) => createElement('a', { href: to.replace('$itemId', params?.itemId ?? ''), className, onClick }, children as never),
  };
});

import Item from './Item';

function make(kind: string, data: Record<string, unknown> | null, extra: Partial<VaultItem> = {}): VaultItem {
  return {
    id: LOGIN,
    owner: `user:${ME}`,
    kind,
    revision: 14,
    keyVersion: 3,
    data,
    sizes: { ciphertext: 1214, itemKey: 1648 },
    ...extra,
  };
}

const github = {
  name: 'GitHub',
  username: 'sam@example.org',
  password: 'hunter2',
  urls: ['https://github.com'],
  notes: 'Personal account.',
  updatedAt: Date.now() - 2 * 3600 * 1000,
  fields: [
    { name: 'Security question', value: 'blue', kind: 'hidden', adminField: 'q1' },
    { name: 'Recovery email', value: 'sam.backup@example.org', kind: 'text' },
  ],
};

function show(item: VaultItem, all: VaultItem[] = [item]) {
  state.item = item;
  state.all = all;
  renderWithIntl(<Item />);
}

const moreButton = () => screen.getByRole('button', { name: 'More actions for GitHub' });

beforeEach(() => {
  for (const fn of [state.trash, state.restore, state.link, state.move, state.navigate, state.backToList, state.ask]) fn.mockReset();
  state.requests = new Map();
  state.access = undefined;
  state.askFailed = false;
  state.askError = undefined;
  state.homeOnly = false;
  state.collections = [];
  state.adminFields = [];
  state.canWrite = () => true;
  state.trashing = false;
});

describe('the item page header', () => {
  it('has Edit as its only main button, and a ⋯ menu', () => {
    show(make('login', github));
    expect(screen.getByRole('link', { name: 'Edit' })).toHaveAttribute('href', `/vault/${LOGIN}/edit`);
    expect(screen.getByRole('heading', { level: 1, name: 'GitHub' })).toBeInTheDocument();
    // Everything else is behind the ⋯ button: no Trash or Websites button on the page.
    expect(screen.queryByRole('button', { name: 'Move to Trash' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Websites and rules' })).not.toBeInTheDocument();
    expect(moreButton()).toBeInTheDocument();
  });

  it('has no End-to-end encrypted card: the lock beside the title carries the text', () => {
    show(make('login', github));
    expect(screen.queryByRole('region', { name: 'End-to-end encrypted' })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'End-to-end encrypted' })).not.toBeInTheDocument();
    const lock = screen.getByRole('button', { name: 'End-to-end encrypted' });
    expect(lock.closest('.title-row')).toContainElement(screen.getByRole('heading', { level: 1 }));
    expect(lock).toHaveAccessibleDescription(/Encrypted on the device that saved it/);
  });

  it('has no What the server holds card either', () => {
    show(make('login', github));
    expect(screen.queryByRole('region', { name: 'What the server holds' })).not.toBeInTheDocument();
    expect(screen.queryByTestId('server-record')).not.toBeInTheDocument();
  });

  it('shows Restore, and no Edit, for an item in the Trash, with only the server record in the menu', async () => {
    show(make('login', { ...github, trashedAt: '2026-11-20T00:00:00.000Z' }));
    expect(screen.getByRole('button', { name: 'Restore' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Edit' })).not.toBeInTheDocument();
    await userEvent.setup().click(moreButton());
    expect(await screen.findAllByRole('menuitem')).toHaveLength(1);
    expect(screen.getByRole('menuitem', { name: 'What the server holds' })).toBeInTheDocument();
  });
});

describe('the ⋯ menu on the page', () => {
  it('offers websites and rules for a login only', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    await user.click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'Websites and rules' })).toBeInTheDocument();
  });

  it('leaves websites out for other kinds, and offers no copy of a passkey', async () => {
    const user = userEvent.setup();
    show(make('passkey', { name: 'GitHub', rpId: 'github.com' }));
    expect(screen.queryByRole('link', { name: 'Edit' })).not.toBeInTheDocument();
    await user.click(moreButton());
    await screen.findByRole('menu');
    expect(screen.queryByRole('menuitem', { name: 'Websites and rules' })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Make a copy' })).not.toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Move to a space' })).toBeInTheDocument();
  });

  it('says a passkey in a space can be used to sign in by everyone who sees it, and says nothing of one in the vault', () => {
    show(make('passkey', { name: 'GitHub', rpId: 'github.com' }, { owner: 'space:00000000-0000-4000-8000-0000000000b1', collectionId: '00000000-0000-4000-8000-0000000000c1' }));
    expect(screen.getByText(/Everyone in the space who can see it can sign in as its owner on github.com/)).toBeInTheDocument();
  });

  it('shows no such note for a passkey in the account\'s own vault', () => {
    show(make('passkey', { name: 'GitHub', rpId: 'github.com' }));
    expect(screen.queryByText(/can sign in as its owner/)).not.toBeInTheDocument();
  });

  it('opens the websites page', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'Websites and rules' }));
    await waitFor(() => expect(state.navigate).toHaveBeenCalledWith({ to: '/vault/$itemId/websites', params: { itemId: LOGIN } }));
  });

  it('opens the create form for a copy', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'Make a copy' }));
    await waitFor(() =>
      expect(state.navigate).toHaveBeenCalledWith({ to: '/vault/new', search: { kind: 'login', copyOf: LOGIN } }),
    );
  });

  it('moves the item to the Trash from the red entry, then goes back to the list', async () => {
    const user = userEvent.setup();
    const item = make('login', github);
    state.trash.mockImplementation((_item: VaultItem, options: { onSuccess: () => void }) => options.onSuccess());
    show(item);
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'Move to Trash' }));
    await waitFor(() => expect(state.trash).toHaveBeenCalledWith(item, expect.objectContaining({ onSuccess: expect.any(Function) })));
    expect(state.backToList).toHaveBeenCalledOnce();
  });
});

describe('What the server holds, in a dialog', () => {
  it('opens from the menu with the record, and Close gives focus back to the ⋯ button', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'What the server holds' }));
    const dialog = await screen.findByRole('dialog', { name: 'What the server holds' });
    expect(within(dialog).getByTestId('server-record')).toHaveTextContent('revision 14 · key version 3');
    expect(within(dialog).getByTestId('server-record')).toHaveTextContent('key 1648 B, encrypted');
    expect(within(dialog).getByTestId('server-record')).toHaveTextContent('body 1214 B, encrypted');
    expect(within(dialog).getByTestId('server-record')).toHaveTextContent(`owner user:${ME}`);
    // The note sits in the dialog, with nothing of the item's own content.
    expect(dialog).toHaveTextContent('No name, address, password or note.');
    expect(dialog).not.toHaveTextContent('hunter2');

    await user.click(within(dialog).getAllByRole('button', { name: 'Close' })[1] as HTMLElement);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(moreButton()).toHaveFocus());
  });

  it('closes on Escape and gives focus back too', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'What the server holds' }));
    await screen.findByRole('dialog');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(moreButton()).toHaveFocus());
  });
});

describe('the first section', () => {
  it('ends a login\'s Sign-in card with its custom fields, right after Website', () => {
    show(make('login', github));
    const card = screen.getByRole('region', { name: 'Sign-in' });
    const labels = Array.from(card.querySelectorAll('.lbl')).map((node) => node.textContent);
    expect(labels).toEqual(['Username', 'Password', 'Website', 'Security questionAdmin', 'Recovery email']);
  });

  it('masks a hidden field, with show and copy, and tags the admin\'s field', async () => {
    const user = userEvent.setup();
    show(make('login', github));
    const card = screen.getByRole('region', { name: 'Sign-in' });
    expect(within(card).queryByText('blue')).not.toBeInTheDocument();
    expect(within(card).getByText('Admin')).toBeInTheDocument();
    expect(within(card).getByText('sam.backup@example.org')).toBeInTheDocument();
    await user.click(within(card).getByRole('button', { name: 'Show the Security question' }));
    expect(within(card).getByText('blue')).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: 'Copy the Security question' })).toBeInTheDocument();
  });

  it('puts them in the card of another kind too', () => {
    const fields = [{ name: 'Employee ID', value: '42', kind: 'text', adminField: 'e1' }];
    show(make('card', { name: 'Visa', number: '4111111111111111', fields }));
    const card = screen.getByRole('region', { name: 'Card' });
    expect(within(card).getByText('Employee ID')).toBeInTheDocument();
    expect(within(card).getByText('42')).toBeInTheDocument();
  });

  it('shows a note\'s text, its custom fields and its attachments', () => {
    show(
      make('note', {
        name: 'GitHub',
        text: 'Wi-Fi: hunter2',
        fields: [{ name: 'Room', value: '12', kind: 'text' }],
        attachments: [{ name: 'map.png', size: 1_500, type: 'image/png', key: 'k', kemlockFile: 'f1' }],
      }),
    );
    const text = screen.getByRole('region', { name: 'Text' });
    expect(text).toHaveTextContent('Wi-Fi: hunter2');
    expect(text).toHaveTextContent('Room');
    expect(screen.getByRole('region', { name: 'Attachments' })).toHaveTextContent('Image · 2 KB');
  });
});

describe('every kind renders', () => {
  const kinds: Array<[string, string, Record<string, unknown>]> = [
    ['login', 'Sign-in', github],
    ['note', 'Text', { name: 'GitHub', text: 'hello' }],
    ['file', 'File', { name: 'GitHub', file: { name: 'a.pdf', size: 10, key: 'k', kemlockFile: 'f' } }],
    ['otp', 'MFA code', { name: 'GitHub', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' }],
    ['backup-codes', 'Recovery codes', { name: 'GitHub', codes: [{ code: 'aaaa' }] }],
    ['passkey', 'Passkey', { name: 'GitHub', rpId: 'github.com' }],
    ['card', 'Card', { name: 'GitHub', number: '4111111111111111' }],
    ['identity', 'Identity', { name: 'GitHub', givenName: 'Ada' }],
    ['contact', 'Contact', { name: 'GitHub', email: 'ada@example.org' }],
    ['certificate', 'Certificate', { name: 'GitHub', certificate: 'nope' }],
    ['ssh-key', 'SSH key', { name: 'GitHub', algorithm: 'ed25519' }],
    ['pgp-key', 'PGP key', { name: 'GitHub' }],
  ];
  it.each(kinds)('%s shows its card, the Linked items card and the menu', (kind, card, data) => {
    show(make(kind, data));
    expect(screen.getByRole('region', { name: card })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Linked items' })).toBeInTheDocument();
    expect(moreButton()).toBeInTheDocument();
  });
});

describe('tags', () => {
  it('are shown, as an import or an app set them', () => {
    show(make('login', { ...github, tags: ['Work', 'Servers'] }));
    expect(screen.getByRole('region', { name: 'Tags' })).toHaveTextContent('Work, Servers');
  });

  it('take no card when there are none', () => {
    show(make('login', github));
    expect(screen.queryByRole('region', { name: 'Tags' })).not.toBeInTheDocument();
  });
});

describe('a counter code', () => {
  it('moves its counter on for the next code', async () => {
    const code = make('otp', { name: 'Bank code', type: 'hotp', counter: 4, secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' });
    show(code);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Next code' }));
    expect(state.save).toHaveBeenCalledWith({ existing: code, kind: 'otp', owner: code.owner, fields: { counter: 5 } });
  });
});

describe('the Linked items card on the page', () => {
  it('lists the linked items and links to them', () => {
    const login = make('login', { ...github, links: [{ id: CODE }] });
    const code = make('otp', { name: 'GitHub code', period: 30, links: [{ id: LOGIN }] }, { id: CODE });
    show(login, [login, code]);
    const card = screen.getByRole('region', { name: 'Linked items' });
    expect(within(card).getByRole('link', { name: /GitHub code/ })).toHaveAttribute('href', `/vault/${CODE}`);
  });

  it('writes the link through the batch of both items', async () => {
    const user = userEvent.setup();
    const login = make('login', github);
    const code = make('otp', { name: 'GitHub code' }, { id: CODE });
    state.link.mockResolvedValue(undefined);
    show(login, [login, code]);
    await user.click(screen.getByRole('button', { name: 'Link an item' }));
    await user.click(await screen.findByRole('button', { name: 'Link GitHub code' }));
    await waitFor(() => expect(state.link).toHaveBeenCalledWith({ a: login, b: code, linked: true }));
  });

  it('unlinks both ends', async () => {
    const user = userEvent.setup();
    const login = make('login', { ...github, links: [{ id: CODE }] });
    const code = make('otp', { name: 'GitHub code', links: [{ id: LOGIN }] }, { id: CODE });
    state.link.mockResolvedValue(undefined);
    show(login, [login, code]);
    await user.click(screen.getByRole('button', { name: 'Unlink GitHub code' }));
    await waitFor(() => expect(state.link).toHaveBeenCalledWith({ a: login, b: code, linked: false }));
  });
});

describe('an item that cannot be read', () => {
  it('says so, offers no Edit and no links to change, and has only What the server holds in its menu', async () => {
    show(make('login', null));
    expect(screen.getByText(/This app can't read this item/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Link an item' })).not.toBeInTheDocument();
    // No empty cards either: they would say the item holds nothing.
    expect(screen.queryByText('Username')).not.toBeInTheDocument();
    expect(screen.queryByText('Linked items')).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'More actions for login' }));
    const entries = await screen.findAllByRole('menuitem');
    expect(entries.map((entry) => entry.textContent)).toEqual(['What the server holds']);
  });

  it("says who to ask when it is a space's: its collection may not be shared with them", () => {
    show(make('login', null, { owner: 'space:00000000-0000-4000-8000-0000000000bb' }));
    expect(screen.getByText(/ask an admin of the space/)).toBeInTheDocument();
  });
});

describe('an item whose password its space hides from this person', () => {
  const shared = { owner: 'space:00000000-0000-4000-8000-0000000000bb', collectionId: '00000000-0000-4000-8000-0000000000cc' } as const;
  beforeEach(() => {
    state.hidesSecrets = () => true;
  });
  afterEach(() => {
    state.hidesSecrets = () => false;
  });

  it('shows and copies neither the password nor a hidden field, and says why', () => {
    show(make('login', github, shared));
    expect(screen.getByText(/^Hidden by this space\. The Klavidor extension and apps still fill it/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /(Show|Copy) the password/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Security question/ })).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toMatch(/hunter2|blue/);
    // What isn't a secret stays: the username and the other field.
    expect(screen.getByRole('button', { name: 'Copy the username' })).toBeInTheDocument();
    expect(screen.getByText('sam.backup@example.org')).toBeInTheDocument();
  });

  it('offers no copy of it, which would show it, and does not say there is one', async () => {
    state.canWrite = () => false;
    show(make('login', github, shared));
    expect(screen.queryByText(/You can still copy it/)).not.toBeInTheDocument();
    expect(screen.getByText(/view access only, with its password hidden/)).toBeInTheDocument();
    await userEvent.setup().click(moreButton());
    const entries = await screen.findAllByRole('menuitem');
    expect(entries.map((entry) => entry.textContent)).toEqual(['What the server holds']);
  });

  it('can still copy an item that has nothing to hide', async () => {
    show(make('note', { name: 'GitHub', text: 'Ring twice.' }, shared));
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'Make a copy' })).toBeInTheDocument();
  });
});

describe('an item this person may only read', () => {
  beforeEach(() => {
    state.canWrite = () => false;
  });

  it('has no Edit, and a menu with a copy and the server record but no Move or Trash', async () => {
    show(make('login', github, { owner: 'space:00000000-0000-4000-8000-0000000000bb', collectionId: '00000000-0000-4000-8000-0000000000cc' }));
    expect(screen.queryByRole('link', { name: 'Edit' })).not.toBeInTheDocument();
    await userEvent.setup().click(moreButton());
    const entries = await screen.findAllByRole('menuitem');
    expect(entries.map((entry) => entry.textContent)).toEqual(['Make a copy', 'What the server holds']);
  });

  it('says it is read-only, and offers no way to link or unlink', () => {
    const login = make('login', { ...github, links: [{ id: CODE }] });
    const code = make('otp', { name: 'GitHub code', links: [{ id: LOGIN }] }, { id: CODE });
    show(login, [login, code]);
    expect(screen.getByText(/You can read this item but not change it/)).toBeInTheDocument();
    const card = screen.getByRole('region', { name: 'Linked items' });
    expect(within(card).getByRole('link', { name: /GitHub code/ })).toBeInTheDocument();
    expect(within(card).queryByRole('button')).not.toBeInTheDocument();
  });

  it('shows no Restore for a read-only item in the Trash', () => {
    show(make('login', { ...github, trashedAt: '2026-11-20T00:00:00.000Z' }));
    expect(screen.queryByRole('button', { name: 'Restore' })).not.toBeInTheDocument();
  });

  it('says nothing about it for an item the person can change', () => {
    state.canWrite = () => true;
    show(make('login', github));
    expect(screen.queryByText(/You can read this item but not change it/)).not.toBeInTheDocument();
  });
});

describe('the websites', () => {
  it('lists the websites of a login wherever its body keeps them', () => {
    show(make('login', { name: 'GitHub', username: 'sam', uris: [{ uri: 'https://github.com' }, { uri: 'example.co', match: 1 }] }));
    const card = screen.getByRole('region', { name: 'Sign-in' });
    expect(within(card).getByRole('link', { name: 'github.com' })).toHaveAttribute('href', 'https://github.com');
    expect(within(card).getByText('example.co')).toBeInTheDocument();
  });

  it('gives an MFA code a Website row from its linked login, read-only, before its custom fields', () => {
    const login = make('login', { ...github, links: [{ id: CODE }] });
    const code = make(
      'otp',
      { name: 'GitHub code', links: [{ id: LOGIN }], fields: [{ name: 'Seat', value: '12', kind: 'text' }] },
      { id: CODE },
    );
    show(code, [login, code]);
    const card = screen.getByRole('region', { name: 'MFA code' });
    const labels = Array.from(card.querySelectorAll('.lbl')).map((node) => node.textContent);
    expect(labels.slice(-2)).toEqual(['Website', 'Seat']);
    expect(within(card).getByRole('link', { name: 'github.com' })).toBeInTheDocument();
    expect(card).toHaveTextContent('From the linked login GitHub. Change it there.');
  });

  it('gives backup codes their own websites, with no note about a login', () => {
    show(make('backup-codes', { name: 'Recovery', codes: [{ code: 'aaaa' }], urls: ['https://own.example'] }));
    const card = screen.getByRole('region', { name: 'Recovery codes' });
    expect(within(card).getByRole('link', { name: 'own.example' })).toBeInTheDocument();
    expect(card).not.toHaveTextContent('From the linked login');
  });

  it('shows no Website row for a code with no websites and no login', () => {
    show(make('otp', { name: 'Code', secret: 'JBSWY3DPEHPK3PXP' }));
    expect(screen.queryByText('Website')).not.toBeInTheDocument();
  });
});

describe('the fields of the admin', () => {
  it('shows the name and type the admin has now, with the Admin tag', async () => {
    state.adminFields = [{ id: 'q1', name: 'Security prompt', type: 'hidden', kinds: 'all' }];
    show(make('login', github));
    const card = screen.getByRole('region', { name: 'Sign-in' });
    expect(within(card).getByText('Security prompt')).toBeInTheDocument();
    expect(within(card).queryByText('Security question')).not.toBeInTheDocument();
    await userEvent.setup().click(within(card).getByRole('button', { name: 'Show the Security prompt' }));
    expect(within(card).getByText('blue')).toBeInTheDocument();
  });
});

describe('moving to the Trash', () => {
  it('cannot be asked while it is already going', async () => {
    state.trashing = true;
    show(make('login', github));
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'Move to Trash' })).toHaveAttribute('aria-disabled', 'true');
  });
});

describe('What the server holds for an item in a collection', () => {
  it('names the collection', async () => {
    const user = userEvent.setup();
    show(make('login', github, { owner: 'space:00000000-0000-4000-8000-0000000000bb', collectionId: '00000000-0000-4000-8000-0000000000cc' }));
    await user.click(moreButton());
    await user.click(await screen.findByRole('menuitem', { name: 'What the server holds' }));
    expect(await screen.findByTestId('server-record')).toHaveTextContent('collection 00000000-0000-4000-8000-0000000000cc');
  });
});

describe('an item opened under an unsigned key', () => {
  it('warns the person and hides the end-to-end encryption badge', () => {
    show(make('login', github, { unsignedKey: true }));
    expect(screen.getByText('Opened with an unsigned key')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /End-to-end encrypted/i })).not.toBeInTheDocument();
  });
});

describe('an item opened under a signed key held read-only', () => {
  it('says what puts it right, not that the key is unsigned', () => {
    show(make('login', github, { readOnlyKey: 'untrusted' }));
    expect(screen.getByText('Read only until you compare the member who shared its key')).toBeInTheDocument();
    expect(screen.queryByText('Opened with an unsigned key')).not.toBeInTheDocument();
  });

  it('says a former member shared the key, and an admin shares it again', () => {
    show(make('login', github, { readOnlyKey: 'former' }));
    expect(screen.getByText('Its key was shared by a former member')).toBeInTheDocument();
  });
});

describe('a login of a space with a change-password request', () => {
  const SPACE = '00000000-0000-4000-8000-0000000000bb';
  const COLLECTION = '00000000-0000-4000-8000-0000000000cc';
  const spaceLogin = (extra: Partial<VaultItem> = {}) =>
    make('login', github, { owner: `space:${SPACE}`, collectionId: COLLECTION, ...extra });
  const request = { itemId: LOGIN, requestedAt: 1_764_892_800, requestedBy: ME };
  const asManager = () => {
    state.access = {
      view: { me: { user: ME, role: 'owner', state: 'confirmed' }, grants: [], groups: [], collections: [{ id: COLLECTION }] },
      name: 'Family',
    };
  };

  it('shows its editors a banner with the date, while the request stands', () => {
    state.requests = new Map([[LOGIN, request]]);
    show(spaceLogin());
    expect(screen.getByText('A manager asked for a new password')).toBeInTheDocument();
    expect(screen.getByText(/^Asked on /)).toBeInTheDocument();
  });

  it('shows no banner without a request', () => {
    show(spaceLogin());
    expect(screen.queryByText('A manager asked for a new password')).not.toBeInTheDocument();
  });

  it('shows no banner on an item in the Trash', () => {
    state.requests = new Map([[LOGIN, request]]);
    show(spaceLogin({ data: { ...github, trashedAt: '2026-11-20T00:00:00.000Z' } }));
    expect(screen.queryByText('A manager asked for a new password')).not.toBeInTheDocument();
  });

  it('shows no banner to someone who may only read it and manages nothing', () => {
    state.requests = new Map([[LOGIN, request]]);
    state.canWrite = () => false;
    show(spaceLogin());
    expect(screen.queryByText('A manager asked for a new password')).not.toBeInTheDocument();
  });

  it('offers a manager "Ask editors to change the password" in the menu, and sends it for this item', async () => {
    asManager();
    show(spaceLogin());
    await userEvent.setup().click(moreButton());
    await userEvent.setup().click(await screen.findByRole('menuitem', { name: 'Ask editors to change the password' }));
    await waitFor(() => expect(state.ask).toHaveBeenCalledWith(LOGIN));
  });

  it('does not offer it while a request stands', async () => {
    asManager();
    state.requests = new Map([[LOGIN, request]]);
    show(spaceLogin());
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'What the server holds' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Ask editors to change the password' })).not.toBeInTheDocument();
  });

  it('does not offer it to a member who does not manage it', async () => {
    state.access = {
      view: { me: { user: ME, role: 'member', state: 'confirmed' }, grants: [{ collection: COLLECTION, grantee: `user:${ME}`, permission: 'edit' }], groups: [], collections: [{ id: COLLECTION }] },
      name: 'Family',
    };
    show(spaceLogin());
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'What the server holds' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Ask editors to change the password' })).not.toBeInTheDocument();
  });

  it('does not offer it for an item of the own vault', async () => {
    asManager();
    show(make('login', github));
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'What the server holds' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Ask editors to change the password' })).not.toBeInTheDocument();
  });

  it('says the requests are on the home server, and offers no ask, on a replica', async () => {
    asManager();
    state.homeOnly = true;
    show(spaceLogin());
    expect(screen.getByText(/kept on its home server/)).toBeInTheDocument();
    await userEvent.setup().click(moreButton());
    expect(await screen.findByRole('menuitem', { name: 'What the server holds' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Ask editors to change the password' })).not.toBeInTheDocument();
  });

  it('says the same when the ask itself is refused as home-only, and not that it failed', () => {
    asManager();
    state.askFailed = true;
    state.askError = new ApiError(409, { type: 'urn:kemlock:problem:home-only', title: 'home only', status: 409 });
    show(spaceLogin());
    expect(screen.getByText(/kept on its home server/)).toBeInTheDocument();
    expect(screen.queryByText('The request could not be sent. Try again.')).not.toBeInTheDocument();
  });

  it('says so when the ask failed', () => {
    state.askFailed = true;
    show(spaceLogin());
    expect(screen.getByText('The request could not be sent. Try again.')).toBeInTheDocument();
  });
});
