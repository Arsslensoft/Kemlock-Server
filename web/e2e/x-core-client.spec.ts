// The web vault and kemlock-core, the Dart code of the phone app and the browser extension, on one server: both read
// and write the same items, signed manifests and space chains. The browser is driven here; the phone is
// test/live/web_vault_test.dart of a kemlock-core checkout, run one step at a time, its device kept in a folder
// between steps. KEMLOCK_CORE_DIR names that checkout (`dart pub get` run in it); without it this is skipped.
//
// The account is the setup admin's, so it runs after 1-setup. The second account registers from the phone's side:
// the server's invitation link leads to /invite, which the web vault has no page for.
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { type Browser, type Page, expect, test } from '@playwright/test';
import { watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, newItem, nextCode, signInAsAdmin, signInWithPassword } from './signin';
import { ADMIN, readState, saveState } from './state';

const CORE = process.env['KEMLOCK_CORE_DIR'];
const RESULT = 'KEMLOCK_RESULT ';
const SPACE = 'X-core space';
const IN_SPACE = `${SPACE}: Team logins`;
const MEMBER = { name: 'X Second', email: 'x-second@example.co', password: 'second account passphrase 42' };

// Every warning the vault has about signatures, signed lists and older copies (i18n `manifest.*` and `repair.*`).
const SYNC_WARNING = new RegExp(
  [
    "What the server holds doesn't match",
    'older signed list',
    'signed list of items the server sent',
    'no signed list of items',
    'older than your devices',
    'your devices saw',
    'came back',
    'deleted without a signature',
    'could not have reached',
    'changed at the same revision',
    'that (is|are) not (its|their) writer',
    'no longer edit',
    '(has|have) no signature',
    'saved without a signature',
    'could not save the signed list',
  ].join('|'),
);

interface Entry {
  kind: string;
  json: Record<string, unknown>;
}

/** What a step of the phone says it holds. */
interface Report {
  items: Entry[];
  /** The websites of each login and code, as the phone's models read them. */
  sites: Record<string, string[]>;
  skipped: number;
  held: unknown[];
  unread: unknown[];
  files: Record<string, { onServer: boolean; bytes: string | null }>;
}

interface SpaceReport extends Report {
  /** What the phone held of the space before the step's own changes. */
  first: Report;
}

const run = promisify(execFile);

/** Runs one step of the phone whose device is in `folder`. */
async function phone<T = Report>(folder: string, step: string, input: object = {}): Promise<T> {
  const { baseURL, totpSecret, totpStep } = readState();
  const env = {
    ...process.env,
    KEMLOCK_URL: baseURL,
    KEMLOCK_EMAIL: ADMIN.email,
    KEMLOCK_PASSWORD: ADMIN.password,
    KEMLOCK_TOTP_SECRET: totpSecret ?? '',
    KEMLOCK_TOTP_AFTER: String(totpStep ?? 0),
    KEMLOCK_STATE: folder,
    KEMLOCK_STEP: step,
    KEMLOCK_INPUT: JSON.stringify(input),
  };
  const args = ['test', 'test/live/web_vault_test.dart', '--reporter', 'expanded', '--no-color'];
  let out: string;
  try {
    ({ stdout: out } = await run('dart', args, { cwd: CORE, env, maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60_000 }));
  } catch (error) {
    const failed = error as { message: string; stdout?: string; stderr?: string };
    throw new Error(`the phone's ${step} step failed: ${failed.message}\n${failed.stdout ?? ''}\n${failed.stderr ?? ''}`);
  }
  const line = out.split('\n').find((candidate) => candidate.includes(RESULT));
  if (!line) throw new Error(`the phone's ${step} step printed no result:\n${out}`);
  return JSON.parse(line.slice(line.indexOf(RESULT) + RESULT.length)) as T;
}

/** An entry's name: a note's is `title`. */
const nameOf = (entry: Entry): string => String(entry.json['title'] || entry.json['name'] || '');

function entries(report: Report, kind: string, name: string): Array<Record<string, unknown>> {
  return report.items.filter((entry) => entry.kind === kind && nameOf(entry) === name).map((entry) => entry.json);
}

/** The one live entry of that kind and name the phone holds. */
function one(report: Report, kind: string, name: string): Record<string, unknown> {
  const found = entries(report, kind, name).filter((json) => !json['trashedAt']);
  expect(found, `one live ${kind} called ${name} on the phone`).toHaveLength(1);
  return found[0] as Record<string, unknown>;
}

/** The hosts of an entry's websites, each once: the phone keeps the host it fills on and the address as it was typed. */
const sitesOf = (report: Report, json: Record<string, unknown>): string[] => [
  ...new Set((report.sites[String(json['id'])] ?? []).map((site) => (site.includes('://') ? new URL(site).host : site))),
];

/** Nothing the phone was served is held back, unreadable or left out. */
function whole(report: Report, when: string): void {
  expect.soft(report.held, `held on the phone ${when}`).toEqual([]);
  expect.soft(report.unread, `unreadable on the phone ${when}`).toEqual([]);
  expect.soft(report.skipped, `left out on the phone ${when}`).toBe(0);
}

async function stubPlacement(page: Page): Promise<void> {
  await page.route('**/kem/v1/placement', (route) =>
    route.fulfill({
      status: 404,
      contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'urn:kemlock:problem:not-found', title: 'Not found', status: 404 }),
    }),
  );
}

// A page load would sign out, so the journey moves by clicking.
async function allItems(page: Page): Promise<void> {
  await page.getByRole('link', { name: 'All items' }).first().click();
  await page.getByRole('searchbox', { name: 'Search the vault' }).fill('');
}

const row = (page: Page, name: string) => page.getByRole('row', { name: new RegExp(`(^|\\s)${name}(\\s|$)`) });

/** Opens an item from the list, waiting for the sync that brings it. */
async function openItem(page: Page, name: string): Promise<void> {
  await allItems(page);
  await page.getByRole('searchbox', { name: 'Search the vault' }).fill(name);
  await row(page, name).first().getByRole('link').first().click({ timeout: 90_000 });
  await expect(page.getByRole('heading', { name, level: 1, exact: true })).toBeVisible();
}

/** No warning about signatures or older data. The vault checks its signed lists a moment after a sync. */
async function quiet(page: Page, when: string): Promise<void> {
  await allItems(page);
  await page.waitForTimeout(5_000);
  await expect.soft(page.locator('.notice').filter({ hasText: SYNC_WARNING }), `warnings ${when}`).toHaveCount(0);
  await expect.soft(page.locator('.notice.error'), `errors ${when}`).toHaveCount(0);
}

async function fill(page: Page, label: string, value: string): Promise<void> {
  await page.getByRole('main').getByLabel(label, { exact: true }).fill(value);
}

async function save(page: Page, name: string): Promise<void> {
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByRole('heading', { name, level: 1, exact: true })).toBeVisible({ timeout: 60_000 });
}

/** Opens the form of a new item, in a space collection when `where` names one. */
async function startItem(page: Page, type: string, heading: string, where?: string): Promise<void> {
  await expect(async () => {
    await allItems(page);
    await newItem(page, type);
    await expect(page.getByRole('heading', { name: heading })).toBeVisible();
    // The collections a member may write to are read again only after a minute.
    if (where) await page.getByLabel('Save to').selectOption({ label: where }, { timeout: 10_000 });
  }).toPass({ timeout: 150_000 });
}

interface LoginInput {
  name: string;
  username: string;
  password: string;
  website: string;
  note?: string;
}

async function newLogin(page: Page, login: LoginInput, where?: string): Promise<void> {
  await startItem(page, 'Login', 'New login', where);
  await fill(page, 'Name', login.name);
  await fill(page, 'Username', login.username);
  await fill(page, 'Password', login.password);
  await fill(page, 'Website 1', login.website);
  if (login.note) await fill(page, 'Notes', login.note);
  await save(page, login.name);
}

/** A note with one file, waiting until the file is on the server. */
async function newFileNote(page: Page, title: string, file: string, bytes: Buffer, where?: string): Promise<void> {
  await startItem(page, 'Note', 'New note', where);
  await fill(page, 'Name', title);
  await fill(page, 'Note', 'a file from the web vault');
  await page.getByLabel('Add a file').setInputFiles({ name: file, mimeType: 'application/octet-stream', buffer: bytes });
  await save(page, title);
  await expect(page.getByRole('button', { name: `Download ${file}` })).toBeEnabled({ timeout: 60_000 });
}

async function download(page: Page, note: string, file: string): Promise<Buffer> {
  await openItem(page, note);
  const button = page.getByRole('button', { name: `Download ${file}` });
  await expect(button).toBeEnabled({ timeout: 90_000 });
  const started = page.waitForEvent('download');
  await button.click();
  return readFileSync(await (await started).path());
}

async function openSpace(page: Page, button: string | RegExp = `Open ${SPACE}`): Promise<void> {
  await allItems(page);
  await page.getByRole('link', { name: 'Spaces' }).first().click();
  await page.getByRole('button', { name: button, exact: typeof button === 'string' }).click();
  await expect(page.getByRole('button', { name: 'All spaces' })).toBeVisible();
}

/** The numbers of a person's own key, as their Devices page shows them. */
async function ownFingerprint(page: Page): Promise<string[]> {
  await chooseFromAccountMenu(page, 'Devices & apps');
  const groups = page.getByRole('region', { name: "Your account's key fingerprint" }).locator('.fp-digits');
  await expect(groups).toHaveCount(12);
  return groups.allTextContents();
}

/** Compares the fingerprint on show with the other person's own, and types the group left out. */
async function matchFingerprint(page: Page, theirs: string[]): Promise<void> {
  await expect(page.locator('.confirm-panel .fp')).toHaveText([...theirs.slice(0, -1), '?????'].join(' '));
  await page.getByLabel('Type the last group of digits, which only their app shows').fill(theirs.at(-1) ?? '');
  await page.getByRole('button', { name: 'It matches' }).click();
}

/** Invites an address to the server and returns the token of the link the admin is shown. */
async function inviteToServer(page: Page, email: string): Promise<string> {
  await chooseFromAccountMenu(page, 'Admin console');
  await page.getByRole('link', { name: 'Users & spaces' }).first().click();
  await page.getByLabel('Email to invite').fill(email);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = page.getByText(/\/invite\?token=/);
  const check = page.getByRole('dialog');
  await expect(link.or(check)).toBeVisible();
  if (await check.isVisible()) {
    await check.getByLabel('Code from your authenticator app').fill(await nextCode());
    await check.getByRole('button', { name: 'Confirm' }).click();
  }
  await expect(link).toBeVisible();
  const token = new URL((await link.innerText()).trim()).searchParams.get('token') ?? '';
  await chooseFromAccountMenu(page, 'My Vault');
  return token;
}

async function signInMember(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ baseURL: readState().baseURL });
  const page = await context.newPage();
  await stubPlacement(page);
  await signInWithPassword(page, MEMBER.email, MEMBER.password);
  await expect(page).toHaveURL(/\/vault$/, { timeout: 90_000 });
  return page;
}

// The same bytes for both sides, none of them text.
const bytesOf = (seed: number): Buffer => Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 31 + seed) % 256));

test.skip(!CORE, 'Set KEMLOCK_CORE_DIR to a kemlock-core checkout to run the web vault against its code');

test('the web vault and kemlock-core read and write the same vault and space', async ({ page, browser }) => {
  test.setTimeout(45 * 60_000);
  const problems = watchForCspProblems(page);
  const device = mkdtempSync(join(tmpdir(), 'kemlock-x-core-'));
  try {
    await stubPlacement(page);
    await signInAsAdmin(page);

    await test.step('a: the web makes one of each, the phone reads every field', async () => {
      await newLogin(page, {
        name: 'X login',
        username: 'sam@x.example',
        password: 'Cross-client-pass-1!',
        website: 'https://login.x.example',
        note: 'a login note',
      });

      await startItem(page, 'Note', 'New note');
      await fill(page, 'Name', 'X note');
      await fill(page, 'Note', 'a note made in the web vault');
      await save(page, 'X note');

      await startItem(page, 'Card', 'New card');
      await fill(page, 'Name', 'X card');
      await fill(page, 'Cardholder', 'Sam Rivera');
      await fill(page, 'Card number', '4111111111111111');
      await fill(page, 'Expires', '12/30');
      await fill(page, 'Security code', '123');
      await fill(page, 'PIN', '4321');
      await save(page, 'X card');

      const identity = {
        'First name': 'Sam',
        'Middle name': 'Q',
        'Last name': 'Rivera',
        Company: 'Example Co',
        'Date of birth': '1990-04-05',
        Email: 'sam.identity@x.example',
        Phone: '+1 555 0100',
        'Address line 1': '1 Cross Street',
        'Address line 2': 'Unit 2',
        City: 'Tunis',
        'State or region': 'North',
        'Postal code': '1001',
        Country: 'Tunisia',
      };
      await startItem(page, 'Identity', 'New identity');
      await fill(page, 'Name', 'X identity');
      for (const [label, value] of Object.entries(identity)) await fill(page, label, value);
      await save(page, 'X identity');

      await startItem(page, 'MFA code', 'New MFA code');
      await fill(page, 'Name', 'X code');
      await fill(page, 'Issuer', 'Example');
      await fill(page, 'Account', 'sam');
      await fill(page, 'Secret key', 'JBSWY3DPEHPK3PXP');
      await fill(page, 'Website', 'code.x.example');
      await save(page, 'X code');

      const report = await phone<Report & { totpStep: number | null }>(device, 'signin');
      if (report.totpStep !== null) saveState({ totpStep: report.totpStep });
      whole(report, 'after its first sync');
      const login = one(report, 'login', 'X login');
      expect.soft(login).toMatchObject({
        username: 'sam@x.example',
        password: 'Cross-client-pass-1!',
        note: 'a login note',
        urls: ['https://login.x.example'],
      });
      // The phone's autofill goes by host.
      expect.soft(sitesOf(report, login)).toEqual(['login.x.example']);
      expect.soft(one(report, 'note', 'X note')).toMatchObject({ text: 'a note made in the web vault' });
      expect.soft(one(report, 'card', 'X card')).toMatchObject({
        cardholder: 'Sam Rivera',
        number: '4111111111111111',
        expMonth: 12,
        expYear: 2030,
        code: '123',
        pin: '4321',
      });
      expect.soft(one(report, 'identity', 'X identity')).toMatchObject({
        givenName: 'Sam',
        middleName: 'Q',
        familyName: 'Rivera',
        company: 'Example Co',
        birthDate: '1990-04-05',
        email: 'sam.identity@x.example',
        phone: '+1 555 0100',
        address: {
          lines: ['1 Cross Street', 'Unit 2'],
          city: 'Tunis',
          region: 'North',
          postalCode: '1001',
          country: 'Tunisia',
        },
      });
      const code = one(report, 'otp', 'X code');
      expect.soft(code).toMatchObject({
        type: 'totp',
        issuer: 'Example',
        label: 'sam',
        secret: 'JBSWY3DPEHPK3PXP',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
      });
      expect.soft(sitesOf(report, code)).toEqual(['code.x.example']);
    });

    await test.step('b: the phone edits, adds and deletes, the web shows it', async () => {
      const report = await phone(device, 'vault', {
        ops: [
          { op: 'editLogin', name: 'X login', username: 'sam@phone.example', password: 'Changed-on-the-phone-2!' },
          { op: 'editNote', name: 'X note', title: 'X renamed note', text: 'changed on the phone' },
          { op: 'addNote', title: 'X phone note', text: 'written on the phone' },
          { op: 'delete', list: 'cards', name: 'X card' },
        ],
      });
      whole(report, 'after it changed the vault');
      expect.soft(one(report, 'login', 'X login')).toMatchObject({ username: 'sam@phone.example' });
      expect.soft(entries(report, 'card', 'X card')).toEqual([]);

      const main = page.getByRole('main');
      await openItem(page, 'X phone note');
      await expect.soft(main).toContainText('written on the phone');
      await openItem(page, 'X renamed note');
      await expect.soft(main).toContainText('changed on the phone');
      await openItem(page, 'X login');
      await expect(main).toContainText('sam@phone.example', { timeout: 90_000 });
      await page.getByRole('button', { name: 'Show the password', exact: true }).click();
      await expect.soft(main).toContainText('Changed-on-the-phone-2!');
      await allItems(page);
      await page.getByRole('searchbox', { name: 'Search the vault' }).fill('X card');
      await expect.soft(row(page, 'X card')).toHaveCount(0, { timeout: 90_000 });
      await quiet(page, 'after the phone changed the vault');
    });

    let space = '';
    await test.step('c: a space made in the web, edited on the phone', async () => {
      await allItems(page);
      await page.getByRole('link', { name: 'Spaces' }).first().click();
      await page.getByLabel('Space name').fill(SPACE);
      await page.getByLabel('First collection').fill('Team logins');
      await page.getByRole('button', { name: 'Make the space' }).click();
      await expect(page.getByRole('heading', { name: SPACE, level: 1 })).toBeVisible({ timeout: 60_000 });
      space = /\/spaces\/([0-9a-f-]{36})/.exec(page.url())?.[1] ?? '';
      expect(space).not.toBe('');
      const made = {
        name: 'X space login',
        username: 'ops@x.example',
        password: 'Space-pass-from-web-1!',
        website: 'https://space.x.example',
      };
      await newLogin(page, made, IN_SPACE);

      const report = await phone<SpaceReport>(device, 'space', {
        space,
        ops: [
          { op: 'editLogin', name: 'X space login', username: 'ops@phone.example', password: 'Space-pass-from-phone-2!' },
          { op: 'addLogin', name: 'X space core', username: 'core@x.example', password: 'Space-pass-new-3!' },
        ],
      });
      whole(report.first, 'at its first sync of the space');
      whole(report, 'after it changed the space');
      expect.soft(one(report.first, 'login', 'X space login')).toMatchObject({
        username: made.username,
        password: made.password,
      });

      const main = page.getByRole('main');
      await openItem(page, 'X space core');
      await expect.soft(main).toContainText('core@x.example');
      await expect.soft(main.getByText('Unverified key')).toHaveCount(0);
      await openItem(page, 'X space login');
      await expect(main).toContainText('ops@phone.example', { timeout: 90_000 });
      await quiet(page, 'after the phone changed the space');
      await openSpace(page);
      await expect.soft(page.getByText("This space can't be checked")).toHaveCount(0);
    });

    await test.step('d: a member writes, is made view-only, then removed, and the keys are replaced', async () => {
      const token = await inviteToServer(page, MEMBER.email);
      await phone<unknown>(device, 'register', { ...MEMBER, invite: token });
      const member = await signInMember(browser);
      const memberProblems = watchForCspProblems(member);

      await openSpace(page);
      await page.getByRole('button', { name: 'Invite people' }).click();
      const invite = page.getByRole('form', { name: 'Invite someone' });
      await invite.getByLabel('Email', { exact: true }).fill(MEMBER.email);
      await invite.getByLabel('Team logins').check();
      await invite.getByLabel('What they can do in those collections').selectOption({ label: 'Can edit' });
      await invite.getByRole('button', { name: 'Send the invitation' }).click();
      await expect(page.getByRole('row', { name: new RegExp(MEMBER.name) })).toBeVisible({ timeout: 60_000 });

      // First contact: the member compares the owner who invited them, then accepts.
      const ownersKey = await ownFingerprint(page);
      const membersKey = await ownFingerprint(member);
      await openSpace(member, /^Open /);
      await matchFingerprint(member, ownersKey);
      await member.getByRole('button', { name: 'Accept the invitation' }).click();
      await expect(member.getByText('Needs confirming')).toBeVisible({ timeout: 60_000 });

      const confirm = page.getByRole('button', { name: `Confirm ${MEMBER.name}` });
      await expect(async () => {
        await openSpace(page);
        await expect(confirm).toBeVisible({ timeout: 5_000 });
      }).toPass({ timeout: 90_000 });
      await confirm.click();
      await matchFingerprint(page, membersKey);
      await expect(confirm).toHaveCount(0, { timeout: 60_000 });

      const written = {
        name: 'X member login',
        username: 'member@x.example',
        password: 'Member-pass-4!',
        website: 'https://member.x.example',
      };
      await newLogin(member, written, IN_SPACE);
      // The owner sees it while the member may still write it, and has time to sign a list naming it.
      await openItem(page, written.name);
      await page.waitForTimeout(10_000);
      await quiet(page, 'after the member wrote');

      await openSpace(page);
      const grants = page.getByRole('form', { name: 'Grant access' });
      await grants.getByLabel('Collection', { exact: true }).selectOption({ label: 'Team logins' });
      await grants.getByLabel('Person or group').selectOption({ label: MEMBER.name });
      await grants.getByLabel('Permission', { exact: true }).selectOption({ label: 'Can view' });
      await grants.getByRole('button', { name: 'Grant', exact: true }).click();
      await expect(page.locator('.row', { hasText: `${MEMBER.name} → Team logins` })).toContainText('Can view', {
        timeout: 60_000,
      });
      // The phone never saw the member's login. It holds it until the owner's browser has signed the list again, seconds
      // after the grant (docs/crypto.md, "Former writers").
      let viewOnly = await phone<SpaceReport>(device, 'space', { space });
      await expect(async () => {
        if (viewOnly.unread.length > 0) viewOnly = await phone<SpaceReport>(device, 'space', { space });
        expect(viewOnly.unread).toEqual([]);
      }).toPass({ timeout: 60_000 });
      whole(viewOnly, 'after the member was made view-only');
      expect.soft(one(viewOnly, 'login', written.name)).toMatchObject({ password: written.password });

      await openSpace(page);
      await page.getByRole('button', { name: `Remove ${MEMBER.name}`, exact: true }).click();
      await page.getByRole('button', { name: 'Remove', exact: true }).click();
      await expect(page.getByText(`${MEMBER.name} no longer has access`)).toBeVisible({ timeout: 60_000 });
      await page.getByRole('button', { name: 'Replace the keys' }).click();
      const done = page.getByText(/The keys are replaced: \d+ items? encrypted again\./);
      const anyway = page.getByRole('button', { name: 'Replace keys anyway' });
      await expect(done.or(anyway)).toBeVisible({ timeout: 120_000 });
      if (await anyway.isVisible()) {
        expect.soft(false, 'replacing the keys would hold an item nobody removed').toBe(true);
        await anyway.click();
      }
      await expect(done).toBeVisible({ timeout: 120_000 });
      await expect.soft(page.getByText(/held and not encrypted again/)).toHaveCount(0);

      const report = await phone<SpaceReport>(device, 'space', {
        space,
        ops: [{ op: 'addLogin', name: 'X after rekey', username: 'after@x.example', password: 'After-rekey-pass-5!' }],
      });
      whole(report.first, 'after the keys were replaced');
      whole(report, 'after it wrote under the new keys');
      expect.soft(one(report, 'login', written.name)).toMatchObject({ password: written.password });
      expect.soft(one(report, 'login', 'X space login')).toMatchObject({ password: 'Space-pass-from-phone-2!' });

      const main = page.getByRole('main');
      await openItem(page, 'X after rekey');
      await expect.soft(main).toContainText('after@x.example');
      await openItem(page, written.name);
      await expect.soft(main).toContainText('member@x.example');
      await quiet(page, 'after the keys were replaced');
      await openSpace(page);
      await expect.soft(page.getByText("This space can't be checked")).toHaveCount(0);
      await expect.soft(page.getByText('This space waits for its keys to be replaced')).toHaveCount(0);
      expect.soft(memberProblems).toEqual([]);
      await member.context().close();
    });

    await test.step('e: a file attached by one is opened byte for byte by the other', async () => {
      await newFileNote(page, 'X file note', 'web-own.bin', bytesOf(1));
      await newFileNote(page, 'X space file note', 'web-space.bin', bytesOf(2), IN_SPACE);
      const own = await phone(device, 'vault', {
        ops: [
          {
            op: 'addNote',
            title: 'X phone file note',
            text: 'a file from the phone',
            file: { name: 'phone-own.bin', bytes: bytesOf(3).toString('base64') },
          },
        ],
      });
      const shared = await phone<SpaceReport>(device, 'space', {
        space,
        ops: [
          {
            op: 'addNote',
            title: 'X phone space file note',
            text: 'a file from the phone',
            file: { name: 'phone-space.bin', bytes: bytesOf(4).toString('base64') },
          },
        ],
      });
      whole(own, 'with files in the vault');
      whole(shared, 'with files in the space');
      expect.soft(own.files['web-own.bin']?.bytes).toBe(bytesOf(1).toString('base64'));
      expect.soft(shared.files['web-space.bin']?.bytes).toBe(bytesOf(2).toString('base64'));
      expect.soft(own.files['phone-own.bin']?.onServer).toBe(true);
      expect.soft(shared.files['phone-space.bin']?.onServer).toBe(true);

      expect.soft((await download(page, 'X phone file note', 'phone-own.bin')).equals(bytesOf(3))).toBe(true);
      expect.soft((await download(page, 'X phone space file note', 'phone-space.bin')).equals(bytesOf(4))).toBe(true);
      await quiet(page, 'after the files');
    });

    await test.step('f: duplicates merged by one read well on the other', async () => {
      // Two logins that share a website, username and password, each with one more website of its own.
      const twins = async (name: string, host: string, username: string): Promise<void> => {
        for (const own of ['a', 'b']) {
          await startItem(page, 'Login', 'New login');
          await fill(page, 'Name', name);
          await fill(page, 'Username', username);
          await fill(page, 'Password', 'Same-pass-twice-6!');
          await fill(page, 'Website 1', `https://${host}`);
          await page.getByRole('button', { name: 'Add a website' }).click();
          await fill(page, 'Website 2', `https://${own}.${host}`);
          await save(page, name);
        }
      };
      /** One live login with the websites of both, and the other in the Trash. */
      const merged = (report: Report, name: string, host: string): void => {
        whole(report, `after ${name} was merged`);
        const sites = sitesOf(report, one(report, 'login', name));
        expect.soft([...sites].sort()).toEqual([`a.${host}`, `b.${host}`, host]);
        expect.soft(entries(report, 'login', name).filter((json) => json['trashedAt'])).toHaveLength(1);
      };

      await twins('X dup core', 'core.dup.example', 'dup@core.example');
      merged(await phone(device, 'merge', { name: 'X dup core' }), 'X dup core', 'core.dup.example');
      await allItems(page);
      await page.getByRole('searchbox', { name: 'Search the vault' }).fill('X dup core');
      await expect(row(page, 'X dup core')).toHaveCount(1, { timeout: 90_000 });
      await openItem(page, 'X dup core');
      const main = page.getByRole('main');
      await expect.soft(main).toContainText('a.core.dup.example');
      await expect.soft(main).toContainText('b.core.dup.example');
      await page.getByRole('link', { name: /^Trash/ }).click();
      await expect.soft(main.getByText('X dup core').first()).toBeVisible();

      await twins('X dup web', 'web.dup.example', 'dup@web.example');
      await page.getByRole('link', { name: 'Duplicates' }).first().click();
      await page.getByRole('article').filter({ hasText: 'X dup web' }).getByRole('button', { name: 'Review' }).click();
      const preview = page.getByRole('region', { name: 'Merge preview' });
      await preview.getByRole('button', { name: 'Merge', exact: true }).click();
      await expect(page.getByRole('status').filter({ hasText: 'Merged into X dup web' })).toBeVisible({
        timeout: 90_000,
      });
      merged(await phone(device, 'vault'), 'X dup web', 'web.dup.example');
      await quiet(page, 'after both merges');
    });

    expect(problems).toEqual([]);
  } finally {
    rmSync(device, { recursive: true, force: true });
  }
});
