// I-03 on the phone, second half: the web page approves the phone, and prints the twelve groups that phone/i03-sso.sh types from. PHRASE is
// what the phone shows: the page has to show the same five words.
await step('I-03 P: the web page shows the same words and approves', async () => {
  const w = globalThis.ssoPhone, m = w.locator('main');
  await go(w, '/devices', 2000);
  await until('the request is there', async () => /is asking to sign in/.test(await m.innerText()), 20000);
  const seen = await m.innerText();
  if (globalThis.PHRASE && !seen.includes(PHRASE)) throw new Error('other words than the phone shows');
  await w.getByRole('button', { name: /^Approve/ }).first().click();
  await until('the request is gone', async () => !/is asking to sign in/.test(await m.innerText()), 15000);
  return 'groups ' + [...seen.matchAll(/Group \d+:\s*(\d{5})/g)].map((x) => x[1]).join(' ');
});
