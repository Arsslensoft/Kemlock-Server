// X-15, X-16: Robin shares a space with Kai, who is signed in on all three devices. Kai's invitation is accepted on the web, both
// compare the numbers, an item arrives on each device, changes there, and leaves all of them when Robin takes Kai out again.
// The phone has to be on its Vault page; the script opens the app and unlocks it.
const { execFile } = await import('node:child_process');
const phone = (...a) => new Promise((ok) => execFile(W + '/u', a, (e, out) => ok(String(out))));
// Another app may be in front, a mail app from the scenarios of the letters
await new Promise((ok) => execFile(process.env.HOME + '/Android/Sdk/platform-tools/adb', ['-s', 'emulator-5556', 'shell', 'am', 'start', '-n', 'com.arsslensoft.klavidor/.MainActivity'], ok));
const name = 'Shared ' + new Date().toISOString().slice(11, 19).replace(/:/g, ''), item = 'Key for ' + name;
const compare = async (p, digits) => { const last = p.getByRole('textbox', { name: /last group/i }); if (await last.isVisible({ timeout: 3000 }).catch(() => false)) await last.fill(digits.at(-1)); };
// The phone's list is long: its search field finds the login, or says that nothing matches
// Without a phone attached its part is left out, and the result says so
const attached = await new Promise((ok) => execFile(process.env.HOME + '/Android/Sdk/platform-tools/adb', ['-s', 'emulator-5556', 'get-state'], (e) => ok(!e))); if (!attached) say('   no phone: only W and E are checked');
const onP = async () => {
  let l = await phone('l'); if (/Vault locked/.test(l)) l = await phone('fill', 'Master password', st.people.kai.phonePassword, '--', 'hide', '--', 'tap', 'Unlock', '--', 'sleep', '6', '--', 'l');
  if (!l.includes(item + ' ~Search')) { await phone('fill', 'Search the vault', item, '--', 'hide'); l = await phone('l'); } return l.includes(item + ' ~Search') && !/No matches/.test(l);
};
// The web lists 25 at a time, so its search is filled in too
const onW = async () => await km.getByRole('link', { name: item }).count() > 0;
const onE = async () => JSON.stringify(await X.call('logins', {})).includes(item);
// A new Robin each time: a space can't be deleted, and an account in dozens of them reaches the limit of requests a minute.
const r = await newcomer('robin15', 'Robin Hale'); await go(r, '/spaces', 1200); const k = await ensure('kai', '/spaces'); const rm = r.locator('main'), km = k.locator('main');
await X.open(); if (!(await X.call('popup')).state.unlocked) await X.call('unlock', { password: st.people.kai.extensionPassword });
const kaiFp = await numbers(k), robinFp = await numbers(r); let space, itemPath;
await step('X-15 Robin makes a space and invites Kai', async () => {
  await go(r, '/spaces', 1000); await rm.getByRole('textbox', { name: 'Space name' }).fill(name); await rm.getByRole('textbox', { name: 'First collection' }).fill('Keys'); await click(r, 'Make the space');
  await until('the space is there', async () => /\/spaces\/[0-9a-f-]{36}/.test(r.url()) || (await rm.innerText()).includes(name));
  if (!/\/spaces\/[0-9a-f-]{36}/.test(r.url())) await rm.getByRole('button', { name: 'Open ' + name }).click(); await sleep(1500); space = new URL(r.url()).pathname;
  await click(r, 'Invite people'); await rm.getByRole('textbox', { name: 'Email' }).fill('kai@example.co'); await rm.locator('label', { hasText: 'Keys' }).first().click(); await click(r, 'Send the invitation');
  await until('Kai is listed as invited', async () => /kai@example.co|Kai Berg/.test(await rm.innerText()));
});
await step('X-15 Kai compares and accepts on the web', async () => {
  await go(k, space, 2500); await compare(k, robinFp); const b = km.getByRole('button', { name: /^(It matches|Accept the invitation)$/ });
  for (let i = 0; i < 2 && await b.first().isVisible().catch(() => false); i++) { await b.first().click(); await sleep(1500); }
});
await step('X-15 Robin compares and confirms Kai', async () => {
  await go(r, space, 1500); await rm.getByRole('button', { name: 'Confirm Kai Berg' }).click(); await sleep(1200); await compare(r, kaiFp); await rm.getByRole('button', { name: 'It matches' }).click();
  await until('Kai can read the name of the space', async () => (await km.innerText()).includes(name));
});
// Each browser and the web vault compare for themselves; the extension and the phone share theirs through the vault
await step('X-15 Kai compares on the extension', async () => {
  const e = await X.page('src/popup/index.html'); await e.getByText('Shared spaces').first().click(); const row = e.locator('.item-main', { hasText: 'Compare fingerprint' });
  await until('it waits for the comparison', async () => await row.count() > 0, 45000);
  // A space of an earlier run may wait too, and none shows its name before it is compared.
  for (let n = 0; n < 6 && !(await e.locator('body').innerText()).includes(name); n++) {
    await until('a space waits for the comparison', async () => await row.count() > 0, 20000); await row.first().click(); await e.getByRole('button', { name: 'It matches' }).waitFor();
    const t = await e.locator('body').innerText(), robins = robinFp.every((d) => t.includes(d)); if (robins && !t.includes('Robin Hale')) throw new Error('it does not name Robin');
    await e.getByRole('button', { name: 'It matches' }).click(); await sleep(2500); if (!(await e.locator('body').innerText()).includes(name)) { await e.reload(); await e.getByText('Shared spaces').first().click(); await e.getByText('Loading…').waitFor({ state: 'detached' }); }
  }
  await until('it has the name of the space', async () => (await e.locator('body').innerText()).includes(name), 20000); await e.close();
});
await step('X-15 a login Robin adds arrives on all three devices of Kai', async () => {
  await go(r, '/vault/new?kind=login', 1500); await rm.getByRole('textbox', { name: 'Name', exact: true }).fill(item); await rm.getByRole('textbox', { name: 'Password', exact: true }).fill('north door 1');
  await rm.getByLabel('Save to').selectOption({ label: name + ': Keys' });
  await go(k, '/vault', 1200); await k.getByPlaceholder('Search the vault').fill(item); await sleep(800); await click(r, 'Save'); await until('Robin has saved it', async () => /\/vault\/[0-9a-f-]{36}/.test(r.url())); itemPath = new URL(r.url()).pathname; st.sharedItemNew = itemPath;
  await Promise.all([until('on Kai\'s web', onW), until('on Kai\'s extension', onE), attached && until('on Kai\'s phone', onP, 45000)]);
});
// The extension takes at most three items a day off on the server's word alone, then it asks as the phone does.
// A phone takes nothing off on the server's word alone: it says that Kai is out, and Kai removes the items
await step('X-16 Robin takes Kai out, and the login leaves all three', async () => {
  await go(r, space, 1500); await rm.getByRole('button', { name: 'Remove Kai Berg' }).click(); await sleep(600); await click(r.getByRole('dialog'), 'Remove');
  await Promise.all([until('gone from Kai\'s web', async () => !(await onW())), until('gone from Kai\'s extension, or it asks', async () => !(await onE()) || ((await X.call('spaces')).server ?? []).some((x) => x.name === name && x.gone)), attached && until('the phone asks Kai to remove it', async () => !(await onP()) || /no longer in a shared space/.test(await phone('l')), 45000)]);
});
