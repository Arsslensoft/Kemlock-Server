// I-01, I-02, I-05: the admin sets up a provider; a person with a verified address comes in through it, one with an unverified address is refused.
const ISSUER = 'https://localhost:18443', here = new URL(A).host;
const s = await ensure('sam', '/admin/sso');
await step('I-01 the admin saves the provider', async () => {
  await fill(s, 'Name people see', 'Example sign-in'); await fill(s, 'Issuer URL', ISSUER); await fill(s, 'Client ID', 'klavidor'); await fill(s, 'Client secret', 'test-secret');
  for (const [name, on] of [['Let people sign in with SSO', true], ['Only accept people whose email domain is verified here', false], ['Create an account at first SSO sign-in', true]]) {
    const b = s.getByRole('switch', { name: new RegExp('^' + name) }).or(s.getByRole('checkbox', { name: new RegExp('^' + name) })).first();
    if ((await b.isChecked()) !== on) await s.getByText(name, { exact: true }).first().click();
  }
  await click(s, 'Save'); say('asked for a code:', await proof(s, 'sam')); await sleep(1500);
  const alerts = await s.locator('[role=alert],[role=status]').allInnerTexts(); say(alerts.join(' | ')); await shot(s, 'sso');
  await go(s, '/admin/sso', 1200); const v = await s.getByLabel('Issuer URL').inputValue(); if (v !== ISSUER) throw new Error('not kept: ' + v);
});
for (const [who, ok] of [['ada', true], ['mal', false]]) await step(ok ? 'I-02 ada signs in through the provider' : 'I-05 mal, whose address is not verified, is refused', async () => {
  const p = await person(who, { fresh: true }); await p.goto(A + '/'); await sleep(600); await fill(p, 'Email', who + '@example.co'); await click(p, 'Continue'); await sleep(900);
  await click(p, 'Sign in with Example sign-in'); await p.waitForURL((u) => u.origin === ISSUER); await p.click('#' + who); await p.waitForURL((u) => u.host === here); await sleep(2500);
  await shot(p, 'sso-' + who); const t = await text(p, 500, 'body'); /* on a later run the person has a vault, which a new browser opens with another device or the kit */ const known = ok && t.includes('already signed in to ' + who + '@example.co'); if (!known && ok === /\/sign-in/.test(new URL(p.url()).pathname)) throw new Error((ok ? 'not in: ' : 'let in: ') + t); return p.url().split('?')[0] + ' ' + t;
});
