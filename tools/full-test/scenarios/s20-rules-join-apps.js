// S-20 on the apps: Noa's new space asks for two-step login, and Kai, who has none, is invited. Accept the invitation on the phone and in
// the extension by hand or with phone/tapin.sh: both have to say why the space can't be joined, and leave the invitation where it is.
const name = 'Two steps ' + new Date().toISOString().slice(11, 19).replace(/:/g, ''), rule = 'Require two-step login';
const n = await ensure('noa', '/spaces'), m = n.locator('main'), card = n.locator('section[aria-labelledby=h-rules]');
await step('S-20 a space that asks for two-step login, and an invitation to Kai', async () => {
  await go(n, '/spaces', 1000);
  await m.getByRole('textbox', { name: 'Space name' }).fill(name);
  await m.getByRole('textbox', { name: 'First collection' }).fill('Keys');
  await click(n, 'Make the space');
  await until('the space is there', async () => /\/spaces\/[0-9a-f-]{36}/.test(n.url()) || (await m.innerText()).includes(name));
  if (!/\/spaces\/[0-9a-f-]{36}/.test(n.url())) await m.getByRole('button', { name: 'Open ' + name }).click();
  await sleep(2500);
  await card.locator('label.switch', { hasText: rule }).first().click();
  const b = card.getByRole('button', { name: 'Save rules' });
  await b.click();
  await sleep(1200);
  const d = n.getByRole('alertdialog').or(n.getByRole('dialog'));
  const asked = (await d.count()) ? (await d.first().innerText()).replace(/\s+/g, ' ') : '';
  if (asked && !/Confirm it's you/.test(asked)) await d.first().getByRole('button').last().click();
  await proof(n, 'noa', 2500);
  await until('the rule is saved', async () => b.isDisabled(), 15000);
  await click(n, 'Invite people');
  await sleep(400);
  await m.getByRole('textbox', { name: 'Email' }).fill('kai@example.co');
  await m.locator('label', { hasText: 'Keys' }).first().click();
  await click(n, 'Send the invitation');
  await until('Kai is invited', async () => /Invited/.test(await m.innerText()));
  return `${name} ${new URL(n.url()).pathname} ${asked}`;
});
