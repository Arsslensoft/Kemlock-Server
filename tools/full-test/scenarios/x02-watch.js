// X-02 (watcher): says when an item whose name starts with the word shows on the web and in the extension. Run it while the phone saves.
const word = globalThis.word ?? 'Phn', secs = globalThis.secs ?? 45, k = P.kai, seen = {}, end = Date.now() + secs * 1000;
await go(k, '/vault?q=' + word, 700);
while (Date.now() < end) {
  const page = await text(k, 4000);
  const lists = await Promise.all(['logins','codes','backupCodes','notes','cards','identities','files','keys','contacts'].map((c) => X.call(c).catch(() => [])));
  const now = Date.now(), names = lists.flat().map((i) => i.name ?? i.title ?? i.issuer ?? '');
  for (const m of new Set(page.match(new RegExp(word + ' [A-Z]\\w+', 'g')) ?? [])) if (!seen['w' + m]) { seen['w' + m] = 1; say('web:', m, now); }
  for (const n of names) if (n.startsWith(word) && !seen['e' + n]) { seen['e' + n] = 1; say('extension:', n, now); }
  await sleep(100);
}
