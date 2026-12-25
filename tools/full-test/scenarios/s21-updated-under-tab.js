// S-21: the server is updated under an open, locked tab: unlocking says so and offers a reload, which works.
const { readdirSync, renameSync } = await import('node:fs'); const dir = process.env.HOME + '/src/Kemlock/wt/server-fixes/web/dist/assets/', olds = readdirSync(dir).filter((n) => /^worker-.*\.js/.test(n));
const me = st.people.kai, ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1200, height: 800 } }), p = await ctx.newPage(); p.setDefaultTimeout(9000);
await p.goto(A + '/sign-in'); await p.getByLabel('Email').fill(me.email); 
for (const n of olds) renameSync(dir + n, dir + 'gone-' + n);
try {
  await step('S-21 a tab of the old version says so', async () => { await click(p, 'Continue').catch(() => 0); await p.getByRole('button', { name: 'Use my master password' }).click({ timeout: 3000 }).catch(() => {}); await p.getByLabel('Master password', { exact: true }).fill(me.password).catch(() => 0); await click(p, 'Open the vault').catch(() => 0); await until('it says so', async () => /Klavidor was updated/.test(await p.locator('body').innerText()), 12000); await p.screenshot({ path: W + '/shots/s21.png' }); await p.setViewportSize({ width: 390, height: 760 }); await p.screenshot({ path: W + '/shots/s21-phone.png' }); });
} finally { for (const n of olds) renameSync(dir + 'gone-' + n, dir + n); }
await step('S-21 the reload brings the new one', async () => { await click(p, 'Reload'); await sleep(2500); const t = await p.locator('body').innerText(); if (/was updated/.test(t)) throw new Error(t.slice(0, 200)); return new URL(p.url()).pathname; });
await ctx.close();
