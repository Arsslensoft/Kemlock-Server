// X-01: the account made on the web is signed in on the extension; the phone signed in before.
const pass = st.people.kai.password, own = 'browser password 1';
await signIn('kai');
await step('X-01 the extension makes its vault', async () => {
  await X.open(true);
  await X.call('createVault', { password: own });
  if (!(await X.call('popup')).state.unlocked) await X.call('unlock', { password: own });
  await X.call('allSitesGranted').catch(() => undefined);
});
await step('X-01 the extension signs in', async () => {
  let s = await X.call('signInKemlock', { server: A, email: 'kai@example.co', password: pass });
  for (let i = 0; i < 6 && s.step !== 'done'; i++) {
    if (s.step === 'masterPassword') s = await X.call('answerStep', { answer: { step: 'masterPassword', password: pass } });
    else if (s.step === 'firstSync') s = await X.call('answerStep', { answer: { step: 'firstSync', go: true } });
    else break;
  }
  return [s, await X.call('syncStatus')];
});
