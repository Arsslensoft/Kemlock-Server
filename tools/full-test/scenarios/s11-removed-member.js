// S-11, whole: three people share a space. One is taken out, the keys are replaced, and the item is saved again. Who is still in reads the
// new save; who was taken out finds neither the space nor the item, by the list or by its address.
// The pauses keep Robin's browser under the server's 240 requests a minute, which three people acting at once would pass.
const pause = () => sleep(40000);
const name = 'Keys ' + new Date().toISOString().slice(11, 19).replace(/:/g, ''), item = 'Gate ' + name;
const r = await ensure('robin', '/spaces'), n = await ensure('noa', '/spaces'), u = await ensure('una', '/spaces');
const rm = r.locator('main'), digits = { robin: await numbers(r), noa: await numbers(n), una: await numbers(u) };
let space, path;
const join = async (who, p) => {
  const m = p.locator('main');
  await go(r, space, 1500);
  await click(r, 'Invite people');
  await rm.getByRole('textbox', { name: 'Email' }).fill(st.people[who].email);
  await rm.locator('label', { hasText: 'Keys' }).first().click();
  await click(r, 'Send the invitation');
  await until(who + ' is invited', async () => /Invited/.test(await rm.innerText()));
  await go(p, space, 2500);
  const last = m.getByRole('textbox', { name: /last group/i });
  if (await last.isVisible().catch(() => false)) await last.fill(digits.robin.at(-1));
  for (let i = 0; i < 2; i++) {
    const b = m.getByRole('button', { name: /^(It matches|Accept the invitation)$/ });
    if (await b.first().isVisible().catch(() => false)) await b.first().click();
    await sleep(1500);
  }
  await go(r, space, 1500);
  await rm.getByRole('button', { name: /^Confirm / }).first().click();
  await sleep(800);
  const theirs = r.getByRole('textbox', { name: /last group/i });
  if (await theirs.isVisible().catch(() => false)) await theirs.fill(digits[who].at(-1));
  await r.getByRole('button', { name: /^(It matches|Confirm)$/ }).last().click();
  await until(who + ' reads the name of the space', async () => (await m.innerText()).includes(name), 20000);
};
await step('S-11 Robin makes a space, and Noa and Una join it', async () => {
  await go(r, '/spaces', 1000);
  await rm.getByRole('textbox', { name: 'Space name' }).fill(name);
  await rm.getByRole('textbox', { name: 'First collection' }).fill('Keys');
  await click(r, 'Make the space');
  await until('the space is there', async () => /\/spaces\/[0-9a-f-]{36}/.test(r.url()) || (await rm.innerText()).includes(name));
  await sleep(2000);
  if (!/\/spaces\/[0-9a-f-]{36}/.test(r.url())) await rm.getByRole('button', { name: 'Open ' + name }).click({ timeout: 30000 });
  await sleep(1500);
  space = new URL(r.url()).pathname;
  await join('noa', n);
  await join('una', u);
});
await pause();
await step('S-11 an item in it opens for all three', async () => {
  await go(r, '/vault/new?kind=login', 1500);
  await fill(r, 'Name', item);
  await rm.getByLabel('Save to').selectOption({ label: name + ': Keys' });
  await rm.getByRole('textbox', { name: 'Password', exact: true }).fill('gate-before');
  await click(r, 'Save');
  path = new URL(await at(r, /^\/vault\/[0-9a-f-]{36}/)).pathname;
  for (const [who, p] of [['noa', n], ['una', u]]) {
    await go(p, path, 2000);
    await until(who + ' has it', async () => (await p.locator('main').innerText()).includes(item), 15000);
  }
});
await pause();
await step('S-11 Una is taken out, and the item leaves her', async () => {
  await go(r, space, 2000);
  await rm.getByRole('button', { name: /^Remove Una/ }).first().click();
  await sleep(600);
  const d = r.getByRole('alertdialog').or(r.getByRole('dialog'));
  if (await d.count()) await d.first().getByRole('button').last().click();
  await proof(r, 'robin', 1500);
  await until('she has it no more', async () => !(await u.locator('main').innerText()).includes(item), 20000);
});
await step('S-11 the keys are replaced', async () => {
  const b = rm.getByRole('button', { name: 'Replace the keys' });
  await b.waitFor({ timeout: 60000 });
  await b.click();
  await sleep(700);
  const d = r.getByRole('dialog');
  if (await d.isVisible().catch(() => false)) await d.getByRole('button').last().click();
  await until('no space waits for its keys', async () => !/waits for its keys|Replace the keys/.test(await rm.innerText()), 60000);
});
await pause();
await step('S-11 a save under the new keys reaches Noa and not Una', async () => {
  await go(r, path, 1500);
  await rm.getByRole('link', { name: 'Edit', exact: true }).click();
  await sleep(1500);
  await rm.getByRole('textbox', { name: 'Username' }).first().fill('after-the-keys');
  await click(r, 'Save');
  await go(n, path, 1500);
  await until('Noa reads it', async () => (await n.locator('main').innerText()).includes('after-the-keys'), 40000);
  await go(u, path, 2500);
  const seen = await u.locator('main').innerText();
  if (seen.includes(item) || seen.includes('after-the-keys')) throw new Error('Una still reads the item');
  await go(u, space, 2500);
  if ((await u.locator('main').innerText()).includes(name)) throw new Error('Una still reads the name of the space');
  return seen.replace(/\s+/g, ' ').slice(0, 160);
});
