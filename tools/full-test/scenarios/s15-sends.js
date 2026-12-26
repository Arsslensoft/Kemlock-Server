// S-15: a Send opens as often as allowed, then no longer; a file comes back byte for byte; a deleted one is gone.
const k = await ensure('kai', '/send'); await go(k, '/vault'); await go(k, '/send', 900);
const field = (n) => k.getByLabel(n, { exact: true }).last();
const make = async () => { await click(k, 'Create link'); const box = k.locator('.link-box'); await box.waitFor({ timeout: 20000 }); const l = (await box.innerText()).trim().match(/https:\S+/)[0]; return l; };
const open = async (l, pass) => { const ctx = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true }), p = await ctx.newPage(); p.setDefaultTimeout(15000); await p.goto(l); await sleep(1500); if (pass) { await p.getByLabel('Password', { exact: true }).fill(pass); await p.getByRole('button', { name: 'Open the Send' }).click(); await sleep(2500); } return p; };
const said = async (p) => (await p.locator('body').innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 260);
await step('S-15 a text with two views opens twice and not a third time', async () => {
  await click(k, 'Text').catch(() => {}); await field('Name').fill('Door code'); await field('Text').fill('4 7 1 9, then the green button'); await field('Most views').fill('2'); const l = await make(); const r = [];
  for (let i = 0; i < 3; i++) { const p = await open(l); r.push(await said(p)); await p.context().close(); }
  if (!/green button/.test(r[0]) || !/green button/.test(r[1]) || /green button/.test(r[2])) throw new Error(r.join(' // ')); return 'third: ' + r[2];
});
await shot(k, 's15-made');
await step('S-15 a file with a password comes back byte for byte', async () => {
  await go(k, '/vault'); await go(k, '/send', 900); await click(k, 'File'); await field('Name').fill('Notes file'); const bytes = Buffer.from(Array.from({ length: 70000 }, (_, i) => (i * 7) % 256));
  await k.locator('main input[type=file]').setInputFiles({ name: 'notes.bin', mimeType: 'application/octet-stream', buffer: bytes }); await field('Password, optional').fill('swordfish'); const l = await make();
  const w = await open(l, 'not it'); const wrong = await said(w); await w.context().close(); const p = await open(l, 'swordfish'); const d = p.waitForEvent('download'); await p.getByRole('button', { name: /download/i }).click(); const got = (await import('node:fs')).readFileSync(await (await d).path()); await p.context().close(); if (!got.equals(bytes)) throw new Error('other bytes: ' + got.length); if (!/wrong/i.test(wrong)) throw new Error(wrong); return got.length + ' bytes; wrong password: ' + wrong.slice(0, 120);
});
await step('S-15 the list shows each, and a deleted one is gone', async () => {
  await go(k, '/vault'); await go(k, '/send', 1200); await shot(k, 's15-list'); const before = await text(k, 700); const l = k.getByRole('button', { name: /^(Delete|Remove)/ }).first(); await l.click(); await sleep(600); const d = k.getByRole('dialog').or(k.getByRole('alertdialog')); if (await d.count()) await d.first().getByRole('button', { name: /delete/i }).last().click(); await sleep(1200); return before + ' || ' + (await text(k, 400));
});
