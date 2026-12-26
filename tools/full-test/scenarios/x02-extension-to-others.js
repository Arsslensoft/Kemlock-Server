// X-02 (extension): every kind the extension makes, timed until the web vault's list shows it.
// The name and the code's secret are new on each run, so that nothing of an earlier run is taken for a pass.
const k = await ensure('kai', '/vault'), N = 'Zext' + Date.now().toString(36).slice(-5), secret = Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[x % 32]).join('');
await go(k, '/vault', 600); await k.getByPlaceholder(/Search the vault/).or(k.getByLabel(/Search the vault/)).first().fill(N);
const only = globalThis.only ?? /./;
const make = (name, f) => only.test(name) && step('X-02 extension ' + name, async () => {
  const t = Date.now(); await f(N + ' ' + name); const saved = Date.now() - t;
  writeFileSync(W + '/tmp/made.txt', `${N} ${name}\t${Date.now()}\n`, { flag: 'a' });
  await k.getByText(new RegExp('^' + N + ' ' + name)).first().waitFor({ timeout: 10000 });
  return `saved in ${saved} ms, on the web after ${Date.now() - t - saved} ms`;
});
const stage = async (path) => { const b = readFileSync(W + '/fix/' + path); const { handle } = await X.call('stageItemFile', { data: b.toString('base64') }, 'files'); return { handle, name: path, type: 'application/octet-stream' }; };
await make('Login', (name) => X.call('saveLogin', { id: null, input: { name, username: 'kai.e', password: 'E-pass-1 ü', websites: ['https://extension.example.com'], note: 'two\nlines' } }));
await make('Code', async (name) => { const c = await X.call('addCodeFromLink', { otpauth: `otpauth://totp/${encodeURIComponent('Ext:kai')}?secret=${secret}&issuer=Ext` }); await X.call('saveCode', { id: c.id, input: { name } }); });
await make('Note', (name) => X.call('saveNote', { id: null, input: { title: name, text: 'From the extension ✓\nline two' } }));
await make('Card', (name) => X.call('saveCard', { id: null, input: { name, cardholder: 'KAI BERG', number: '5555 5555 5555 4444', expMonth: 4, expYear: 2030, code: '123' } }));
await make('Identity', (name) => X.call('saveIdentity', { id: null, input: { name, givenName: 'Kai', familyName: 'Berg', email: 'kai@example.co', address: { lines: ['Havnegade 1'], city: 'Aarhus', postalCode: '8000', country: 'DK' } } }));
await make('File', async (name) => X.call('saveFile', { id: null, input: { name, staged: await stage('photo.bin') } }, 'files'));
await make('SSH', (name) => X.call('generateKey', { input: { kind: 'ssh', name, algorithm: 'ed25519' } }));
await make('PGP', (name) => X.call('generateKey', { input: { kind: 'pgp', type: 'ed25519', name, email: 'kai@example.co', expiresInYears: null } }));
