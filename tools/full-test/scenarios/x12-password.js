// X-12: the master password changed on W. The old one is refused, the new one works, and E is asked to sign in again. P: run phone/x14-signed-out.sh after it.
const me = st.people.kai, old = me.password, next = 'harbour phrase ' + Date.now() % 1e6 + ' lanterns', k = await ensure('kai', '/profile');
await step('X-12 change it, and sign the other devices out', async () => {
  await fill(k, 'Current master password', old); await fill(k, 'New master password', next); await fill(k, 'Type it again', next);
  const box = k.getByLabel(/Sign out my other devices/); if (!(await box.isChecked())) await box.check(); await click(k, 'Change master password');
  await until('it says so', async () => /changed/i.test(await k.locator('body').innerText()), 30000); me.password = next; save();
});
await step('X-12 the old one is refused and the new one opens the vault', async () => {
  const c = await browser.newContext({ ignoreHTTPSErrors: true }), n = await c.newPage(); await n.goto(A + '/sign-in'); await n.getByLabel('Email').fill(me.email); await click(n, 'Continue');
  await n.getByRole('button', { name: 'Use my master password' }).click({ timeout: 4000 }).catch(() => {}); const box = n.getByLabel('Master password', { exact: true });
  await box.fill(old); await click(n, 'Open the vault'); await n.getByText('The email or password is wrong.').waitFor(); await box.fill(next); await click(n, 'Open the vault'); await at(n, /^\/(vault|two-step)/); await c.close();
});
await step('X-12 E says that its session is over', async () => { await X.call('unlock', { password: 'browser password 1' }).catch(() => {}); await X.call('syncNow').catch(() => {}); await until('it says so', async () => /session/i.test(JSON.stringify(await X.call('syncStatus')))); });
