const k = await ensure('kai', '/vault'); if (/unlock/.test(k.url())) { await k.locator('input[type=password]').first().fill('a long pass phrase for kai'); await k.keyboard.press('Enter'); await sleep(3500); }
await go(k, '/vault/new?kind=login', 700); const n = 'Pushed ' + Date.now() % 1e4;
await fill(k, 'Name', n); await fill(k, 'Username', 'push.kai'); await fill(k, 'Password', 'Push-pass-1'); say('saving', n, new Date().toISOString()); await click(k, 'Save'); await sleep(500);
