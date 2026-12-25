import { copyFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { expect, test } from '@playwright/test';
import { signInAsAdmin } from './signin';

test.beforeAll(() => {
  // The admin's two-step secret, kept from the run against 0.5.0.
  copyFileSync(`${homedir()}/.cache/klavidor-sim/e2e-050/state.json`, process.env['KEMLOCK_E2E_STATE'] ?? process.env['E2E_STATE'] ?? (Object.entries(process.env).find(([, v]) => v?.includes('kemlock-e2e-state-'))?.[1] as string));
});

test('everything made with 0.5.0 opens', async ({ page }) => {
  test.setTimeout(240_000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('response', (r) => { if (r.status() >= 400) errors.push(`${r.status()} ${r.url()}`); });
  await signInAsAdmin(page);
  await page.waitForTimeout(3000);
  const main = page.locator('main');
  const links = await main.locator('a[href^="/vault/"]').evaluateAll((a) => [...new Set(a.map((x) => x.getAttribute('href') as string))].filter((h) => /[0-9a-f-]{36}/.test(h)));
  console.log('items', links.length);
  for (const href of links) {
    await page.evaluate((h) => { history.pushState({}, '', h); dispatchEvent(new PopStateEvent('popstate')); }, href);
    await page.waitForTimeout(500);
    const text = await main.innerText();
    console.log(text.replace(/\n+/g, ' | ').slice(0, 130));
    expect(text).not.toMatch(/can't be opened|not found|went wrong/i);
  }
  for (const at of ['/spaces', '/security', '/devices', '/send', '/reports', '/duplicates', '/transfer', '/trash', '/admin', '/admin/users', '/admin/settings', '/admin/federation', '/admin/events']) {
    await page.evaluate((h) => { history.pushState({}, '', h); dispatchEvent(new PopStateEvent('popstate')); }, at);
    await page.waitForTimeout(900);
    console.log(at, '=>', (await main.innerText()).replace(/\n+/g, ' | ').slice(0, 110));
  }
  console.log('errors', JSON.stringify([...new Set(errors)]));
});
