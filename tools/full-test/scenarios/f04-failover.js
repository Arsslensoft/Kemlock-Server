// F-04: the vault's home is down (its proxy answers 502). The extension saves a login: it must reach the replica within seconds, and
// the extension must say so. `server a stop` runs before this, `server a start` after it.
const name = globalThis.downName ?? 'Down Login', t0 = Date.now(), took = () => ((Date.now() - t0) / 1000).toFixed(1) + ' s';
await step('F-04 a login saved while the home is down', async () => {
  await X.call('saveLogin', { id: null, input: { name, username: 'kai.down', password: 'D-pass-1', websites: ['https://down.example.com'] } });
  const before = (await X.call('popup')).state.sync.lastSync;
  for (;;) { const s = (await X.call('popup')).state.sync; if (s.lastSync > before && !s.running) return 'on the second server after ' + took(); if (Date.now() - t0 > 60000) throw new Error('not synced: ' + JSON.stringify(s)); await sleep(200); }
});
