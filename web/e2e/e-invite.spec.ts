import { expect, test } from '@playwright/test';
import { expectAccessible, watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, nextCode, signInAsAdmin } from './signin';

// An invitation from the admin console to an empty vault, with nothing stubbed: the server makes
// the link, and it opens in a new tab of the admin's own browser, which has no session there but
// keeps what another account left. Sign-ups are closed (the setup journey keeps "by invitation"),
// so the account exists only because of the link.
//
// Named so that it runs after the numbered journeys, which make the admin it uses.

const PASSWORD = 'a long pass phrase for the invited one';

test('an invited person makes an account in a browser another account used', async ({ page, browser }) => {
  test.setTimeout(300_000);
  const email = `invited-${Date.now()}@example.co`;

  await signInAsAdmin(page);
  await chooseFromAccountMenu(page, 'Admin console');
  await page.getByRole('link', { name: 'Users & spaces' }).click();
  await page.getByLabel('Email to invite').fill(email);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  // Every write of the console asks again.
  const check = page.getByRole('dialog');
  await check.getByLabel('Code from your authenticator app').fill(await nextCode());
  await check.getByRole('button', { name: 'Confirm' }).click();
  const link = (await page.locator('span.mono', { hasText: '/invite?token=' }).innerText()).trim();

  // As a browser from before each account had its own device id: the one it kept is the admin's.
  const shared = await page.evaluate(() => {
    const own = Object.keys(localStorage).find((key) => key.startsWith('kemlock.deviceId.'));
    const id = own ? localStorage.getItem(own) : null;
    if (id) localStorage.setItem('kemlock.deviceId', id);
    return id;
  });
  expect(shared).toBeTruthy();

  const guest = await page.context().newPage();
  const problems = watchForCspProblems(guest);
  await guest.goto(link);
  // The token has left the address.
  await expect(guest).toHaveURL(/\/invite$/);
  await expect(guest.getByRole('heading', { name: 'Make your account' })).toBeVisible();
  await expectAccessible(guest);
  await guest.getByLabel('The address your invitation was sent to').fill(email);
  await guest.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await guest.getByLabel('Type it again').fill(PASSWORD);
  await guest.getByRole('button', { name: 'Make my account' }).click();

  await expect(guest.getByRole('heading', { name: 'Your account is ready' })).toBeVisible({ timeout: 90_000 });
  await expectAccessible(guest);
  await guest.getByRole('link', { name: 'Open my vault' }).click();
  await expect(guest).toHaveURL(/\/vault$/);
  await expect(guest.getByText('Nothing here yet')).toBeVisible();
  expect(problems).toEqual([]);
  // The server gave the new account an id of its own and the admin's stays for the admin.
  const ids = await guest.evaluate(() =>
    Object.keys(localStorage)
      .filter((key) => key.startsWith('kemlock.deviceId'))
      .map((key) => localStorage.getItem(key)),
  );
  expect(new Set(ids).size).toBe(2);
  await guest.close();

  // The link works once.
  const again = await browser.newContext();
  const late = await again.newPage();
  await late.goto(link);
  await late.getByLabel('The address your invitation was sent to').fill(email);
  await late.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await late.getByLabel('Type it again').fill(PASSWORD);
  await late.getByRole('button', { name: 'Make my account' }).click();
  await expect(late.getByRole('alert')).toContainText("didn't accept this invitation", { timeout: 90_000 });
  await again.close();
});
