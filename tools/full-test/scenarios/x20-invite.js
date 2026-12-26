// X-20 and X-21: Noa makes a space and invites Kai to it. SPACE names it; without one it is named after the time.
const name = globalThis.SPACE ?? `Regatta ${new Date().toISOString().slice(11, 19)}`;
const n = await ensure('noa', '/spaces'), m = n.locator('main');
await go(n, '/spaces', 1500);
await m.getByRole('textbox', { name: /name/i }).first().fill(name);
await m.getByRole('textbox').nth(1).fill('Boats');
await m.getByRole('button', { name: /Make|Create/ }).last().click();
await sleep(4000);
if (/\/spaces$/.test(n.url())) {
  await m.getByRole('button', { name: new RegExp(`Open ${name}`) }).first().click();
  await sleep(2500);
}
await click(n, 'Invite people');
await sleep(500);
await m.getByRole('textbox', { name: 'Email' }).fill('kai@example.co');
await click(n, 'Send the invitation');
await sleep(3000);
await step('X-20 ' + name + ': Kai is invited', async () => { if (!/kai@example\.co/.test(await m.innerText())) throw new Error('no invitation'); });
