// X-13 on E: the account E is signed in to rotates its keys on W. E is signed out and says so, signs in again with the same password,
// still opens every item, and changes go both ways afterwards. It makes a throwaway account of its own, for which ADMIN opens sign-up for
// a moment, and E moves to it with what its vault holds.
const admin = globalThis.ADMIN ?? 'sam', base = st.people[admin].base ?? A, now = Date.now() % 1e5, who = 'rotator' + now;
const me = (st.people[who] = { email: `rotator.${now}@example.co`, name: 'Rita Vogel', password: 'a long pass phrase for rita', base });
const signUps = async (on) => {
  const s = await ensure(admin, '/admin/settings');
  await go(s, '/admin/settings', 1200);
  const b = s.locator('main').getByLabel('Anyone may make an account', { exact: true });
  if ((await b.isChecked()) !== on) {
    await b.locator('xpath=ancestor-or-self::label[1]').first().click();
    await click(s, 'Save Who can make an account');
    await proof(s, admin);
    await sleep(800);
  }
};
const signInE = async () => {
  let s = await X.call('signInKemlock', { server: base, email: me.email, password: me.password });
  for (let i = 0; i < 6 && s.step !== 'done'; i++) {
    if (s.step === 'masterPassword') s = await X.call('answerStep', { answer: { step: 'masterPassword', password: me.password } });
    else if (s.step === 'firstSync') s = await X.call('answerStep', { answer: { step: 'firstSync', go: true } });
    else throw new Error('asked for ' + s.step);
  }
  await X.call('syncNow');
};
await signUps(true);
const w = await person(who, { fresh: true }), m = w.locator('main');
await w.goto(base + '/sign-up');
await fill(w, 'Email', me.email);
await fill(w, 'Name (optional)', me.name);
await fill(w, 'Master password', me.password);
await fill(w, 'Type it again', me.password);
await click(w, 'Make my account');
await until('the account is made', async () => !(await w.getByLabel('Type it again').isVisible()), 60000);
await signUps(false);
await X.call('unlock', { password: 'browser password 1' });
await X.call('signOut', { choice: 'leave' });
await signInE();
const secrets = async () => {
  const all = [];
  for (const { id, name } of await X.call('logins')) all.push(name + ':' + (await X.call('showPassword', { id })));
  return all.sort();
};
const before = await secrets();
await step('X-13 E: the keys are rotated on W', async () => {
  await go(w, '/security', 2000);
  await m.getByRole('button', { name: 'Rotate keys', exact: true }).click();
  await sleep(800);
  const kit = m.getByLabel(/Recovery Kit/).last();
  if (await kit.isChecked().catch(() => false)) await kit.uncheck();
  await m.getByRole('textbox', { name: 'Master password', exact: true }).last().fill(me.password);
  await m.getByRole('button', { name: 'Rotate keys now' }).click();
  await until('it says so', async () => /rotated/i.test(await m.innerText()), 60000);
});
await step('X-13 E: it says that its session is over', async () => {
  await X.call('syncNow').catch(() => {});
  await until('it says so', async () => /session/i.test(JSON.stringify(await X.call('syncStatus'))), 30000);
  if ((await X.call('logins')).length !== before.length) throw new Error('items are missing while it is signed out');
});
await step('X-13 E: the same items open after a new sign-in', async () => {
  await signInE();
  const after = await secrets();
  if (after.join() !== before.join()) throw new Error(`${before.length} items before, ${after.length} after, or not the same`);
  return `${after.length} items`;
});
await step('X-13 E: a change goes both ways', async () => {
  await go(w, '/vault/new?kind=login', 1500);
  await fill(w, 'Name', 'Rotated W ' + now);
  await click(w, 'Save');
  await until('it is on E', async () => (await X.call('logins')).some((l) => l.name === 'Rotated W ' + now), 20000);
  await X.call('saveLogin', { id: null, input: { name: 'Rotated E ' + now, username: 'after', password: 'made-on-E', websites: [] } });
  await go(w, '/vault', 800);
  await until('it is on W', async () => (await m.innerText()).includes('Rotated E ' + now), 20000);
});
