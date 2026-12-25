// S-12: a passkey that opens the vault, and a security key as the second step, with a virtual authenticator.
const who = globalThis.passkeyWho ?? 'noa'; const n = await person(who, { fresh: true }); const cdp = await n.context().newCDPSession(n); await cdp.send('WebAuthn.enable');
const add = async (o = {}) => (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true, ...o } })).authenticatorId;
await signIn(who); await ensure(who, '/security'); await sleep(800);
let platform;
await step('S-12 add a passkey that opens the vault', async () => {
  platform = await add(); await n.getByRole('button', { name: 'Add a passkey' }).first().click(); await n.getByLabel('Your master password, to prove it is you').fill(st.people[who].password); await n.getByRole('button', { name: 'Add a passkey' }).last().click(); await n.getByTestId('passkey').first().waitFor({ timeout: 20000 }); await shot(n, 's12-added'); return (await n.getByTestId('passkey').first().innerText()).replace(/\s*\n+\s*/g, ' | ');
});
await step('S-12 the passkey signs in and opens the vault with no password', async () => {
  await n.goto(A + '/sign-in'); await n.evaluate(() => sessionStorage.clear()); await n.goto(A + '/sign-in'); await n.getByLabel('Email').fill(st.people[who].email); await click(n, 'Continue'); await click(n, 'Sign in with a passkey'); await n.waitForURL(/\/vault$/, { timeout: 20000 }); return text(n, 200);
});
await step('S-12 a security key as the second step', async () => {
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: platform }); await ensure(who, '/security'); await sleep(600); await add({ transport: 'usb', hasResidentKey: false, hasUserVerification: false, isUserVerified: false, hasPrf: false });
  await n.getByRole('button', { name: 'Add a key' }).click(); await sleep(400); say('   form:', await n.locator('main input').evaluateAll((l) => l.map((e) => e.type + ':' + (e.labels?.[0]?.innerText || e.id)).join(' ; ')));
  const nm = n.getByLabel(/name/i); if (await nm.count()) await nm.last().fill('Test key'); await n.getByLabel('Your master password, to prove it is you').fill(st.people[who].password); await shot(n, 's12-key-form'); await click(n, 'Register the key'); await sleep(3000); await shot(n, 's12-key'); return (await text(n, 4000)).match(/Security key.{0,260}/)?.[0];
});
await step('S-12 the password then asks for the key, and the key signs in', async () => {
  await n.goto(A + '/sign-in'); await n.evaluate(() => sessionStorage.clear()); await n.goto(A + '/sign-in'); await signIn(who, { noCode: true, noWait: true }); await sleep(3500); await shot(n, 's12-key-asked'); const asked = await text(n, 500, 'body'); if (!/\/vault$/.test(n.url())) { await n.getByRole('button', { name: /key/i }).first().click(); await n.waitForURL(/\/vault$/, { timeout: 20000 }); } return asked;
});
