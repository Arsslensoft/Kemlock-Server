import { expect, test } from '@playwright/test';
import { freshCode, watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, enterCode, nextCode, signInWithPassword } from './signin';
import { ADMIN, saveState } from './state';

// The Security page on a server that sends no mail (the test server has no SMTP): every second step
// can be turned off and on again, and an account with none makes its recovery code with the master
// password. The admin ends with an authenticator app again, under a new secret
// that later journeys read from the state file.
test('security on a server without mail', async ({ page }) => {
  test.setTimeout(300_000);
  const problems = watchForCspProblems(page);

  await signInWithPassword(page, ADMIN.email, ADMIN.password);
  await enterCode(page);
  await expect(page).toHaveURL(/\/vault$/, { timeout: 60_000 });
  await chooseFromAccountMenu(page, 'Security');

  const app = page.locator('.row', { hasText: 'Authenticator app' }).first();
  // The rows read their status: the On tag and the way to turn the app off are there.
  await expect(app.locator('.tag')).toHaveText('On');
  await expect(page.getByText(/We could not read which second steps are on/)).toHaveCount(0);

  // Notes set straight in the card line up with the rows' text.
  const note = page.locator('.card > p.hint').first();
  await expect(note).toBeVisible();
  expect(await note.evaluate((el) => getComputedStyle(el).paddingLeft)).toBe('20px');

  // Turning the app off takes a current code of the app, as no code can be mailed.
  await app.getByRole('button', { name: 'Turn off' }).click();
  const offForm = page.locator('form.panel-body').filter({ has: page.getByRole('button', { name: 'Turn it off' }) });
  await expect(offForm.getByRole('button', { name: 'Send another code' })).toHaveCount(0);
  await offForm.getByRole('textbox').first().fill(await nextCode());
  await offForm.getByRole('button', { name: 'Turn it off' }).click();
  await expect(app.locator('.tag')).toHaveText('Off', { timeout: 30_000 });
  await expect(app.getByRole('button', { name: 'Set up' })).toBeVisible();

  // With no second step on, the master password shows the recovery code (the admin has one from
  // when the app went on; an account without one would read "Make a recovery code").
  await page.getByRole('button', { name: /^(Make a recovery code|Show the code)$/ }).click();
  const recoveryForm = page.locator('form.panel-body').filter({ has: page.getByRole('button', { name: 'Show the code' }) });
  await recoveryForm.getByLabel('Your master password, to prove it is you').fill(ADMIN.password);
  await recoveryForm.getByRole('button', { name: 'Show the code' }).click();
  await expect(page.getByTestId('recovery-code').locator('code')).toHaveText(/^[a-z0-9 ]{20,}$/i, { timeout: 60_000 });

  // An account made through Kemlock's own sign-in has no Bitwarden record, so no API key: the card
  // says so instead of offering one.
  const apiCard = page.locator('section.card', { has: page.getByRole('heading', { name: 'API key' }) });
  await expect(apiCard.getByText(/signs in only through Kemlock/)).toBeVisible();

  // The authenticator app goes on again, as the first second step, with no proof asked.
  await app.getByRole('button', { name: 'Set up' }).click();
  const typedKey = await page.locator('.scan .cmd code').innerText({ timeout: 60_000 });
  const totpSecret = typedKey.replace(/\s+/g, '');
  const { code, step } = await freshCode(totpSecret);
  await page.getByLabel('Code from your authenticator app').fill(code);
  await page.getByRole('button', { name: 'Turn on two-step login' }).click();
  saveState({ totpSecret, totpStep: step });
  await expect(app.locator('.tag')).toHaveText('On', { timeout: 30_000 });

  expect(problems).toEqual([]);
});
