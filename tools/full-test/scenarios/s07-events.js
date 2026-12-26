// S-07: the event log's filters, and the CSV of what is shown.
const s = await ensure('sam', '/admin/events');
const rows = async () => (await s.locator('main table tbody tr').allInnerTexts()).map((r) => r.replace(/\s+/g, ' ').trim());
const csv = async () => { const d = s.waitForEvent('download', { timeout: 20000 }); await s.locator('main').getByRole('button', { name: /CSV/ }).click(); await sleep(600); await proof(s, 'sam'); return readFileSync(await (await d).path(), 'utf8').trim().split(/\r?\n/); };
await step('S-07 one kind of event, one person', async () => {
  await go(s, '/admin/events', 900); const sel = s.locator('main select'); say('   selects', await sel.count()); await sel.nth(0).selectOption({ label: 'Sign-ins' }); await sleep(900); const a = await rows(); if (!a.length || a.some((r) => !/sign|session|two-step|password/i.test(r))) throw new Error(a.slice(0, 5).join(' // ')); await sel.nth(1).selectOption({ label: 'Kai Berg' }); await sleep(900); const b = await rows(); if (!b.length || b.some((r) => !r.includes('kai@example.co'))) throw new Error(b.slice(0, 5).join(' // ')); await shot(s, 's07-kai', false); return a.length + ' then ' + b.length + ' rows; address ' + new URL(s.url()).search;
});
await step('S-07 the CSV holds the rows of the filter', async () => {
  const c = await csv(); const more = s.locator('main').getByRole('button', { name: /more|next/i }); say('   ' + c.slice(0, 3).join('\n   ')); if (c.slice(1).some((l) => !l.includes('kai@example.co'))) throw new Error('another person in it'); return c.length - 1 + ' lines, page shows ' + (await rows()).length + ', more buttons ' + (await more.count());
});
await step('S-07 no event at all says so', async () => { const sel = s.locator('main select'); await sel.nth(0).selectOption({ label: 'Spaces' }); await sleep(900); await shot(s, 's07-none', false); return (await text(s, 900)).slice(-250); });
