// S-20: an owner sets a space's rules in the web vault. Members see them, the web vault and the extension follow them,
// and the owner takes them back. Robin owns the space, Kai is a member.
const SPACE = process.env.SPACE ?? st.sharedSpace, RULES = ['Require single sign-on', 'Require two-step login', 'One space per member', 'No Sends', 'Always show email', 'No export of this space’s items', 'No sign-in with this space’s passkeys'];
const card = (p) => p.locator('section[aria-labelledby=h-rules]');
const button = (p) => card(p).getByRole('button', { name: 'Save rules' });
const setRules = async (p, on) => { for (const n of RULES) { const s = card(p).getByRole('switch', { name: n }); if ((await s.isChecked()) !== on.includes(n)) await card(p).locator('label.switch', { hasText: n }).first().click(); } };
const saveRules = async (p) => { if (await button(p).isDisabled()) return 'nothing to save'; await button(p).click(); await proof(p, 'robin'); await until('saved', async () => await button(p).isDisabled(), 15000); await sleep(1500); if (!(await button(p).isDisabled())) throw new Error('not saved: ' + (await card(p).innerText()).slice(-300)); };
const r = await ensure('robin', SPACE); const k = await ensure('kai', SPACE); await trust(k, SPACE, r); await go(r, SPACE, 3500); await go(k, SPACE, 2500);
await step('start with no rule on', async () => { await setRules(r, []); for (const l of ['Session timeout', 'Minimum master password length']) await card(r).getByLabel(l).selectOption('0'); return saveRules(r); });
await step('a member sees that none is on', () => until('seen', async () => /No rules are on/.test(await card(k).innerText())));
await step('the owner turns three on', async () => { await setRules(r, ['No Sends', 'No export of this space’s items', 'Always show email']); return saveRules(r); });
await step('the member sees the three', () => until('seen', async () => { const t = await card(k).innerText(); return /No Sends/.test(t) && /No export/.test(t) && /Always show email/.test(t) && !/Require single/.test(t); }));
await k.screenshot({ path: W + '/shots/s20-member.png', fullPage: true });
await step('the member is told why no Send can be made', async () => { await go(k, '/send', 2500); await k.screenshot({ path: W + '/shots/s20-sends.png' }); return text(k, 500); });
await step('the extension shows the numbers of the owner, and opens the space once they are compared', async () => {
  const id = SPACE.split('/').pop(), theirs = (await numbers(r)).join(' '); await go(r, SPACE, 2500); let v; await until('the extension knows the space', async () => (await X.call('spaces')).server.some((x) => x.id === id), 60000);
  v = await X.call('spaceContact', { id }); const shown = (v.digits ?? '').replace(/\D/g, ''); if (shown !== theirs.replace(/\D/g, '')) throw new Error('shows ' + v.digits + ', the owner has ' + theirs); await X.call('spaceTrust', { id, digits: v.digits }); return v.digits;
});
await step('the extension reads the space after it', () => until('read', async () => { const s = (await X.call('spaces')).server.find((x) => SPACE.endsWith(x.id)); return s && s.status !== 'broken' && s.compared; }));
await step('single sign-on is asked about before it is turned on', async () => { await setRules(r, ['Require single sign-on']); await button(r).click(); const d = r.getByRole('alertdialog').or(r.getByRole('dialog')); await sleep(2500); const t = (await d.count()) ? 'dialog: ' + (await d.first().innerText()) : (await card(r).innerText()).slice(-420); await r.screenshot({ path: W + '/shots/s20-sso.png' }); if (await d.count()) await r.keyboard.press('Escape'); return t.replace(/\s+/g, ' '); });
await step('a timeout of a minute', async () => { await setRules(r, []); await card(r).getByLabel('Session timeout').selectOption('1'); await r.screenshot({ path: W + '/shots/s20-timeout.png', fullPage: true }); return saveRules(r); });
await go(k, '/vault', 1000); globalThis.s20 = Date.now(); say('Kai leaves the page alone from', new Date().toISOString().slice(11, 19));
