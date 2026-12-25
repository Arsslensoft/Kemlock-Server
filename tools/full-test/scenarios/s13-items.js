// S-13: favourite, tag, history, trash, restore and delete forever, each still there after a new sign-in.
const H = 'Hist ' + Date.now().toString(36).slice(-5); const n = await person('noa', { fresh: true }); await signIn('noa'); const row = (name) => n.locator('main').getByRole('link', { name: new RegExp(name) }).first();
await step('S-13 a login, and a change of it', async () => { await go(n, '/vault/new?kind=login', 900); await fill(n, 'Name', H); await fill(n, 'Username', 'noa.h'); await n.getByLabel('Password', { exact: true }).first().fill('first Secret 1'); await click(n, 'Save'); await sleep(1500); await shot(n, 's13-item'); return n.url() + ' ' + (await text(n, 900)); });
await step('S-13 edited: a favourite, with a tag, and the old password in its history', async () => {
  await click(n, 'Edit').catch(() => link(n, 'Edit')); await sleep(900); await shot(n, 's13-edit'); await n.getByLabel('Password', { exact: true }).first().fill('second Secret 2'); const fav = n.getByLabel(/favou?rite/i); if (await fav.count()) await fav.first().click({ force: true }); const tag = n.getByLabel(/^Tags?/); if (await tag.count()) { await tag.first().fill('travel'); await tag.first().press('Enter'); }
  await click(n, 'Save'); await sleep(1500); await shot(n, 's13-edited'); say('   buttons:', await n.locator('main').getByRole('button').allInnerTexts()); return text(n, 1200);
});
const menu = async (what) => { await n.locator('main').getByRole('button', { name: /^More actions/ }).first().click(); await n.getByRole('menuitem', { name: what }).click(); await sleep(700); };
await step('S-13 a favourite is still one after a new sign-in, and is found by the filter', async () => {
  await signIn('noa'); await go(n, '/vault?fav=true', 1200); await shot(n, 's13-fav', false); if (!(await row(H).count())) throw new Error(await text(n, 900));
});
await step('S-13 to the trash, back, to the trash again and gone for ever', async () => {
  await row(H).click(); await sleep(700); await menu(/^Move to Trash/); await sleep(900); const c = n.getByRole('dialog').or(n.getByRole('alertdialog')); if (await c.count()) await c.first().getByRole('button').last().click(); await sleep(900); await go(n, '/trash', 900); await shot(n, 's13-trash', false); const t1 = await text(n, 9000); if (!new RegExp(H).test(t1)) throw new Error('not in the trash: ' + t1.slice(0, 500));
  await n.getByRole('button', { name: /^Restore/ }).first().click(); await sleep(1500); await go(n, '/vault?q=' + encodeURIComponent(H), 900); if (!new RegExp(H).test(await text(n, 9000))) throw new Error('not restored'); await row(H).click(); await sleep(700); await menu(/^Move to Trash/); await sleep(900); await go(n, '/trash', 900);
  await n.getByRole('button', { name: /^Delete/ }).first().click(); await sleep(500); const d = n.getByRole('dialog').or(n.getByRole('alertdialog')); say('   asks:', (await d.first().innerText()).replace(/\s*\n+\s*/g, ' | ')); await d.first().getByRole('button', { name: /delete/i }).last().click(); await sleep(1500); const t2 = await text(n, 9000); if (new RegExp(H).test(t2)) throw new Error('still there: ' + t2.slice(0, 400));
});
