// X-09: 200 logins imported on W are on E, each once; deleting them all again leaves nothing behind.
const k = await ensure('kai', '/import-export'), m = k.locator('main'), n = 200, file = `${W}/tmp/bulk.csv`;
writeFileSync(file, 'name,url,username,password\n' + Array.from({ length: n }, (_, i) => `Bulk ${i + 1},https://bulk${i + 1}.example.org,user${i + 1},Bulk-pass-${i + 1}`).join('\n') + '\n');
const bulk = async () => (await X.call('logins')).filter((l) => /^Bulk \d+$/.test(l.name));
await step(`X-09 ${n} items at once`, async () => {
  await go(k, '/import-export', 1200); await m.locator('input[type=file]').first().setInputFiles(file); await click(k, 'Read the file'); await sleep(1500);
  await m.getByRole('button', { name: /^Import \d+/ }).click(); const t = await until('all on E', async () => (await bulk()).length >= n, 60000); await sleep(3000);
  const l = await bulk(); if (l.length !== n || new Set(l.map((x) => x.name)).size !== n) throw new Error(`${l.length} items, ${new Set(l.map((x) => x.name)).size} names`); return t + ' ms';
});
// So many deletions at once stop the sync until the person says that they are meant
await step('X-09 deleting them all asks first, then they go from W too', async () => {
  for (const l of await bulk()) await X.call('deleteLogin', { id: l.id }); await X.call('emptyTrash');
  await until('it asks', async () => (await X.call('syncStatus')).problem === 'removals', 60000); const { pendingRemovals } = await X.call('syncStatus'); await X.call('confirmRemovals');
  await until('W has none', async () => !(await text(k, 20000)).includes('Bulk'), 30000); return pendingRemovals + ' removals';
});
