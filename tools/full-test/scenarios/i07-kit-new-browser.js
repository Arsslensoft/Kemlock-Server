// I-07: an account with no master password, on a browser it never used: two pieces of its Recovery Kit open the vault.
// Needs globalThis.kit, the three pieces (made in S-kit).
const q = await person('ada' + Date.now());
await step('I-07 a new browser, opened with two pieces of the kit', async () => {
  await q.goto('https://localhost:9443/'); await sleep(800); await fill(q, 'Email', 'ada@example.co'); await click(q, 'Continue'); await sleep(900); await click(q, 'Sign in with Example sign-in'); await q.waitForURL(/18080/); await q.click('#ada'); await q.waitForURL(/sign-in\/device/); await sleep(1500);
  await shot(q, 'dev1'); await q.getByRole('button', { name: /Recovery Kit/ }).click(); await sleep(1200);
  await q.getByLabel('Piece 1').fill(kit[0]); await q.getByLabel('Piece 2').fill(kit[2]); await sleep(800); await shot(q, 'dev2');
  await q.locator('form button[type=submit]').click(); await sleep(2500); await shot(q, 'dev3');
  const t = await text(q, 1500, 'body'); if (!t.includes('Adas first note')) throw new Error(q.url() + ' ' + t.slice(0, 500));
});
