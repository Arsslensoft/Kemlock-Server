delete st.people.noa.secret; save();
// S-12: a passkey that opens the vault, and a security key as the second step, with a virtual authenticator.
const who = globalThis.passkeyWho ?? 'noa'; const n = await person(who, { fresh: true }); const cdp = await n.context().newCDPSession(n); await cdp.send('WebAuthn.enable');
const add = async (o = {}) => (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true, ...o } })).authenticatorId;
await signIn(who); await ensure(who, '/security'); await sleep(800);
let platform;
await step('S-12 add a passkey that opens the vault', async () => {
  platform = await add(); await n.getByRole('button', { name: 'Add a passkey' }).first().click(); await sleep(500); const d = n.getByRole('dialog'); await shot(n, 's12-add'); say('   asks:', (await d.first().innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 400));
  const pw = d.getByLabel('Master password', { exact: true }); if (await pw.count()) await pw.fill(st.people[who].password); await d.getByRole('button', { name: /Add a passkey|Confirm|Continue/ }).last().click(); await n.getByTestId('passkey').first().waitFor({ timeout: 20000 }); return (await n.getByTestId('passkey').first().innerText()).replace(/\s*\n+\s*/g, ' | ');
});
await step('S-12 the passkey signs in and opens the vault with no password', async () => {
  await n.goto(A + '/sign-in'); await n.evaluate(() => sessionStorage.clear()); await n.goto(A + '/sign-in'); await n.getByLabel('Email').fill(st.people[who].email); await click(n, 'Continue'); await click(n, 'Sign in with a passkey'); await n.waitForURL(/\/vault$/, { timeout: 20000 }); return text(n, 200);
});
