// I-03 on the phone, first half: someone new, who has no master password, signs up through the provider on the web. Prints the name of
// their button on the provider's page, which phone/i03-sso.sh taps. The page stays signed in for the second half.
await step('I-03 P: someone new signs up through the provider', async () => {
  const w = (globalThis.ssoPhone = await person('ssoPhone', { fresh: true }));
  await w.goto(A);
  await fill(w, 'Email', 'someone@example.co');
  await click(w, 'Continue');
  await w.getByRole('button', { name: /^Sign in with Example/ }).click();
  const a = w.locator('#fresh');
  await a.waitFor();
  const who = new URL(await a.getAttribute('href'), w.url()).searchParams.get('as');
  await a.click();
  await at(w, /^\/vault$/, 30000);
  return who;
});
