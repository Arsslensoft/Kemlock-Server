// I-06, the password half: a space that asks for single sign-on refuses the password of its members, on a new browser and in one that
// is signed in and locked, and tells them why. The owner's own password goes on working, and the rule taken back brings the member's back.
// Needs a provider on the server (i01-sso.js). Robin owns the space, Una is the member.
const name = 'Only SSO ' + new Date().toISOString().slice(11, 19).replace(/:/g, '');
const r = await ensure('robin', '/spaces'), a = await ensure('una', '/spaces'), rm = r.locator('main'), am = a.locator('main');
const words = async (p) => (await p.locator('body').innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 600);
const card = r.locator('section[aria-labelledby=h-rules]'), rule = 'Require single sign-on';
const setRule = async (on) => {
  await go(r, space, 2500);
  const s = card.getByRole('switch', { name: rule });
  if ((await s.isChecked()) !== on) await card.locator('label.switch', { hasText: rule }).first().click();
  const b = card.getByRole('button', { name: 'Save rules' });
  await b.click();
  const d = r.getByRole('alertdialog').or(r.getByRole('dialog'));
  await sleep(1200);
  let said = '';
  if (await d.count()) {
    said = (await d.first().innerText()).replace(/\s+/g, ' ');
    if (!/Confirm it's you/.test(said)) await d.first().getByRole('button').last().click();
  }
  await proof(r, 'robin', 2500);
  await until('the rule is saved', async () => b.isDisabled(), 15000);
  return said;
};
/** The password of `who` in a browser that knows nothing yet: the page after it. */
const withPassword = async (who) => {
  const me = st.people[who], c = await browser.newContext({ ignoreHTTPSErrors: true }), p = await c.newPage();
  await p.goto(A + '/sign-in');
  await p.getByLabel('Email').fill(me.email);
  await click(p, 'Continue');
  await p.getByRole('button', { name: 'Use my master password' }).click({ timeout: 4000 }).catch(() => {});
  await p.getByLabel('Master password', { exact: true }).fill(me.password);
  await click(p, 'Open the vault');
  await sleep(3500);
  const seen = { path: new URL(p.url()).pathname, words: await words(p) };
  await p.screenshot({ path: `${W}/shots/i06-${who}.png` });
  await c.close();
  return seen;
};
let space;
await step('I-06 Robin makes a space with Una in it', async () => {
  const robin = await numbers(r), una = await numbers(a);
  await go(r, '/spaces', 1000);
  await rm.getByRole('textbox', { name: 'Space name' }).fill(name);
  await rm.getByRole('textbox', { name: 'First collection' }).fill('Keys');
  await click(r, 'Make the space');
  await until('the space is there', async () => /\/spaces\/[0-9a-f-]{36}/.test(r.url()) || (await rm.innerText()).includes(name));
  if (!/\/spaces\/[0-9a-f-]{36}/.test(r.url())) await rm.getByRole('button', { name: 'Open ' + name }).click();
  await sleep(1500);
  space = new URL(r.url()).pathname;
  await click(r, 'Invite people');
  await rm.getByRole('textbox', { name: 'Email' }).fill(st.people.una.email);
  await rm.locator('label', { hasText: 'Keys' }).first().click();
  await click(r, 'Send the invitation');
  await until('Una is invited', async () => /Invited/.test(await rm.innerText()));
  await go(a, space, 2500);
  await am.getByRole('textbox', { name: /last group/i }).fill(robin.at(-1)).catch(() => 0);
  for (let i = 0; i < 2; i++) {
    const b = am.getByRole('button', { name: /^(It matches|Accept the invitation)$/ });
    if (await b.first().isVisible().catch(() => false)) await b.first().click();
    await sleep(1500);
  }
  await go(r, space, 1500);
  await rm.getByRole('button', { name: /^Confirm / }).first().click();
  await sleep(800);
  const last = r.getByRole('textbox', { name: /last group/i });
  if (await last.isVisible().catch(() => false)) await last.fill(una.at(-1));
  await r.getByRole('button', { name: /^(It matches|Confirm)$/ }).last().click();
  await until('Una is in', async () => !/Invited|Waiting/.test(await rm.innerText()), 15000);
});
await step('I-06 the password works before', async () => (await withPassword('una')).path);
await step('I-06 Robin asks for single sign-on', () => setRule(true));
await step('I-06 the password is refused on a new browser, with the reason', async () => {
  const s = await withPassword('una');
  if (/^\/vault/.test(s.path)) throw new Error('the password still opens the vault');
  return `${s.path} : ${s.words}`;
});
await step('I-06 and in the browser that is signed in, once it is locked', async () => {
  await go(a, '/vault', 1500);
  await a.getByRole('button', { name: /^Account menu/ }).click();
  await a.getByText('Lock the vault', { exact: true }).last().click();
  await at(a, /unlock/);
  const box = a.getByRole('textbox', { name: 'Master password', exact: true }).or(a.locator('input[type=password]')).first();
  await box.waitFor();
  await box.fill(st.people.una.password);
  await click(a, 'Open the vault');
  await sleep(3500);
  await a.screenshot({ path: W + '/shots/i06-unlock.png' });
  return `${new URL(a.url()).pathname} : ${await words(a)}`;
});
await step("I-06 the owner's password works", async () => {
  // Robin has a second step by mail: being asked for it says that the password was taken
  const s = await withPassword('robin');
  if (/asks for single sign-on|is wrong/.test(s.words)) throw new Error(s.words);
  return `${s.path} : ${s.words.slice(0, 200)}`;
});
await step('I-06 the rule taken back brings the password back', async () => {
  await setRule(false);
  const s = await withPassword('una');
  if (!/^\/vault/.test(s.path)) throw new Error(s.path + ' : ' + s.words);
});
