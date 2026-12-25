// S-20: an owner sets a space's rules in the web vault. Members see them, the web vault and the extension follow them,
// and the owner takes them back. Robin owns the space, Kai is a member.
const SPACE = '/spaces/eb9990cc-d040-46e5-ba0b-1a1dbb1cef60', RULES = ['Require single sign-on', 'Require two-step login', 'One space per member', 'No Sends', 'Always show email', 'No export of this space’s items', 'No sign-in with this space’s passkeys'];
const card = (p) => p.locator('section[aria-labelledby=h-rules]');
const button = (p) => card(p).getByRole('button', { name: 'Save rules' });
const setRules = async (p, on) => { for (const n of RULES) { const s = card(p).getByRole('switch', { name: n }); if ((await s.isChecked()) !== on.includes(n)) await card(p).locator('label.switch', { hasText: n }).first().click(); } };
const saveRules = async (p) => { if (await button(p).isDisabled()) return 'nothing to save'; await button(p).click(); await proof(p, 'robin'); await until('saved', async () => await button(p).isDisabled(), 15000); await sleep(1500); if (!(await button(p).isDisabled())) throw new Error('not saved: ' + (await card(p).innerText()).slice(-300)); };
const r = await ensure('robin', SPACE); const k = await ensure('kai', SPACE); await trust(k, SPACE, r); await go(r, SPACE, 3500); await go(k, SPACE, 2500);
await step('start with no rule on', async () => { await setRules(r, []); for (const l of ['Session timeout', 'Minimum master password length']) await card(r).getByLabel(l).selectOption('0'); return saveRules(r); });
