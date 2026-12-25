// S-16: after net/restore.sh start, server C (9445) holds A's backup: Kai signs in there and finds every item and file.
const C = 'https://localhost:9445'; const k = await ensure('kai', '/vault'); const nav = async (p) => (await p.locator('nav, aside').first().innerText()).replace(/\s*\n+\s*/g, ' | '); const mine = await nav(k);
await step('S-16 the restored server holds the same vault', async () => {
  st.people.kaiC = { ...st.people.kai }; const c = await person('kaiC', { fresh: true }); await signIn('kaiC', { base: C }); await sleep(1500); const there = await nav(c); await shot(c, 's16-c', false); const n = (t) => t.match(/All items \| (\d+)/)?.[1]; if (there !== mine) throw new Error('A: ' + mine + ' // C: ' + there); return n(there) + ' items';
});
await step('S-16 a file opens there', async () => {
  const c = P.kaiC; await go(c, '/vault?kind=file', 900); await c.locator('main').getByRole('link').filter({ hasText: /File/ }).first().click(); await sleep(900); await shot(c, 's16-file', false); const d = c.waitForEvent('download', { timeout: 15000 }); await c.locator('main').getByRole('button', { name: /download/i }).first().click(); const f = await (await d).path(); return (await import('node:fs')).statSync(f).size + ' bytes, ' + (await text(c, 200));
});
