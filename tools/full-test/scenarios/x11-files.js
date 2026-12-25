// X-11: a file has the same bytes on every device. The phone's half is phone/x11-files.sh.
const { createHash, randomBytes } = await import('node:crypto'); const sha = (b) => createHash('sha256').update(b).digest('hex');
const k = await ensure('kai', '/vault'), name = 'File ' + Date.now() % 1e5, bytes = randomBytes(3 * 1024 * 1024), path = `${W}/files/from-web.bin`; writeFileSync(path, bytes);
const onE = async (id) => { const o = await X.call('openItemFile', { ref: { kind: 'file', id } }); let b = Buffer.alloc(0); for (let i = 0; ; i++) { const d = Buffer.from(await X.call('readOpened', { handle: o.handle, index: i }), 'base64'); if (!d.length) break; b = Buffer.concat([b, d]); } await X.call('closeOpened', { handle: o.handle }); return b; };
const onW = async (id) => { await go(k, '/vault/' + id, 1500); const [d] = await Promise.all([k.waitForEvent('download', { timeout: 20000 }), k.locator('main').getByRole('button', { name: /Download/ }).first().click()]); const to = `${W}/files/back.bin`; await d.saveAs(to); return readFileSync(to); };
await step('X-11 a file from W has the same bytes on E', async () => {
  await btn(k, 'New item').click(); await k.getByRole('navigation', { name: 'New item' }).getByRole('link', { name: 'File', exact: true }).click(); await sleep(800);
  await k.getByLabel('Choose a file').setInputFiles(path); await fill(k, 'Name', name); await click(k, 'Save'); await k.getByRole('heading', { name, level: 1 }).waitFor({ timeout: 30000 });
  const id = k.url().split('/').pop(); await until('on E', async () => (await X.call('files')).some((f) => f.id === id && f.onServer), 30000);
  const e = sha(await onE(id)); if (e !== sha(bytes)) throw new Error('other bytes: ' + e); return sha(bytes);
});
const phone = (await X.call('files')).find((f) => f.name === 'from-phone.bin');
if (phone) await step('X-11 the file from P has the same bytes on W and E', async () => { const w = sha(await onW(phone.id)), e = sha(await onE(phone.id)); if (w !== e) throw new Error(`W ${w}, E ${e}`); return w + ' (compare with the phone script)'; });
