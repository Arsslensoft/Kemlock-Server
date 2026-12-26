// X-02 (web): every kind of item, made in the web vault's forms, timed until the extension holds it.
// The phone is timed beside it by `x02-phone.sh`, which reads its screen.
const k = await ensure('kai', '/vault'), F = (n) => W + '/fix/' + n, read = (n) => readFileSync(F(n), 'utf8');
const list = async () => (await Promise.all(['logins', 'codes', 'backupCodes', 'notes', 'cards', 'identities', 'files', 'keys', 'contacts'].map((c) => X.call(c).then((v) => v.map((i) => i.name ?? i.title ?? i.issuer ?? i.label)).catch((e) => ['ERR ' + c + e.message])))).flat();
// New names on each run, so that nothing of an earlier run is taken for a pass
const run = Date.now().toString(36).slice(-5);
const make = (kind, plain, f, slow) => step('X-02 web ' + plain, async () => {
  const name = plain.replace('C ', `C${run} `);
  await go(k, '/vault/new?kind=' + kind, 500); await fill(k, 'Name', name); await f();
  const t = Date.now(); await click(k, 'Save'); await at(k, /^\/vault\/[0-9a-f-]{36}$/, slow ?? 15000); const saved = Date.now() - t;
  writeFileSync(W + '/tmp/made.txt', `${name}\t${Date.now()}\n`, { flag: 'a' });
  for (;;) { if ((await list()).includes(name)) return `saved in ${saved} ms, extension after ${Date.now() - t - saved} ms`; if (Date.now() - t > 12000) throw new Error('not in the extension after 12 s: ' + (await list()).join(', ')); await sleep(100); }
});
writeFileSync(W + '/tmp/made.txt', '');
// A vault keeps one contact for each PGP key and one entry for each code, so each run has its own.
const { execFileSync } = await import('node:child_process'), { mkdtempSync, rmSync } = await import('node:fs');
const secret = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
const ring = mkdtempSync(W + '/tmp/gnupg-'), gpg = (...a) => execFileSync('gpg', ['--homedir', ring, '--batch', '--quiet', '--passphrase', '', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
gpg('--quick-gen-key', `Contact ${run} <contact.${run}@example.co>`, 'ed25519', 'default', 'never'); const key = gpg('--armor', '--export'); try { execFileSync('gpgconf', ['--homedir', ring, '--kill', 'all']); } catch { /* no agent ran */ } rmSync(ring, { recursive: true, force: true });
await make('login', 'C Login', async () => { await fill(k, 'Username', 'kai.berg'); await fill(k, 'Password', 'W-pass-1 é"\\'); await fill(k, 'Website 1', 'https://shop.example.com'); await k.getByLabel('Notes', { exact: true }).fill('line one\nline two ☕'); });
await make('otp', 'C Code', async () => { await fill(k, 'Issuer', 'Shop'); await fill(k, 'Account', 'kai'); await fill(k, 'Secret key', secret); });
await make('backup-codes', 'C Recovery', async () => { await fill(k, 'Service', 'Shop'); await fill(k, 'Codes', '4f2a-91c0\n7b3e-0d58\n1111-2222'); });
await make('note', 'C Note', async () => { await fill(k, 'Note', 'Première ligne\nsecond line ✓'); });
await make('file', 'C File', async () => { await k.getByLabel('Choose a file').setInputFiles(F('photo.bin')); await fill(k, 'Name', `C${run} File`); });
await make('card', 'C Card', async () => { await fill(k, 'Cardholder', 'KAI BERG'); await k.getByLabel('Card number').fill('4111111111111111'); await k.getByLabel('Expires').fill('11/29'); await k.getByLabel('Security code').fill('381'); await k.getByLabel('PIN').fill('4821'); });
await make('identity', 'C Identity', async () => { await fill(k, 'First name', 'Kai'); await fill(k, 'Last name', 'Berg'); await fill(k, 'Email', 'kai@example.co'); await fill(k, 'Phone', '+45 12 34 56 78'); await fill(k, 'Address line 1', 'Havnegade 1'); await fill(k, 'City', 'Aarhus'); await fill(k, 'Postal code', '8000'); await fill(k, 'Country', 'Denmark'); });
await make('contact', 'C Contact', async () => { await fill(k, 'Email', 'contact@example.co'); await fill(k, 'Public key', key); });
await make('certificate', 'C Certificate', async () => { await fill(k, 'Certificate', read('cert.pem')); await fill(k, 'Private key', read('ckey.pem')); });
await make('ssh-key', 'C SSH', async () => { await k.getByRole('radio', { name: /^Ed25519/ }).locator('xpath=ancestor::label').click(); await click(k, 'Generate key'); await sleep(1500); });
await make('pgp-key', 'C PGP', async () => { await fill(k, 'Email address (for generating)', 'kai@example.co'); await k.getByRole('radio', { name: /^Ed25519/ }).locator('xpath=ancestor::label').click(); await click(k, 'Generate PGP key'); await sleep(3000); });
// The phone and the extension keep one of two equal ones, so the web vault does not save the second.
const twin = (kind, plain, says, f) => step('X-02 web keeps ' + plain, async () => {
  await go(k, '/vault/new?kind=' + kind, 500); await fill(k, 'Name', `C${run} twin`); await f(); await click(k, 'Save');
  await until('it says which one is there', async () => says.test(await k.locator('main').innerText()), 5000); if (!/\/vault\/new/.test(k.url())) throw new Error('it was saved');
});
await twin('contact', 'one contact for a key', new RegExp(`C${run} Contact`), async () => { await fill(k, 'Email', 'other@example.co'); await fill(k, 'Public key', key); });
await twin('otp', 'one entry for a code', /already/i, async () => { await fill(k, 'Issuer', 'Shop'); await fill(k, 'Account', 'someone'); await fill(k, 'Secret key', secret); });
await go(k, '/vault', 500);
