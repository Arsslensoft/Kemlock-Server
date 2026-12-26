// S-12: an authenticator app as the second step. Somebody new turns it on, a wrong code is refused, and the right one signs in.
await newcomer('tara', 'Tara Voll');
await step('S-12 turn the authenticator app on', async () => { await authenticator('tara'); await shot(P.tara, 's12-app-on'); });
await step('S-12 the password alone does not sign in, and a wrong code is refused', async () => {
  const p = await person('tara', { fresh: true }), right = totp(st.people.tara.secret), wrong = right.slice(0, 5) + ((Number(right[5]) + 1) % 10); await signIn('tara', { noCode: true, noWait: true }); const c = p.getByLabel('Code from your authenticator app'); await c.waitFor({ timeout: 60000 });
  await c.fill(wrong); await click(p, 'Open the vault'); await p.locator('[role=alert], .err').first().waitFor(); if (/\/vault/.test(p.url())) throw new Error('signed in with ' + wrong); return text(p, 500, 'body');
});
await step('S-12 the right code opens the vault', async () => { await person('tara', { fresh: true }); await signIn('tara'); return P.tara.url(); });
