// S-06: what an admin does to an account takes effect at once on a page that person has open. Sam is the admin, Dan the person.
await ensure('sam', '/admin/overview'); const s = await ensure('sam', '/admin/users'), row = () => s.getByRole('region', { name: 'Users', exact: true }).getByRole('row', { name: /dan@example\.co/ }).first();
const state = async () => (await row().innerText()).replace(/\s*\n+\s*/g, ' | ');
/** Waits until Dan's open page is out of the vault, and says how long that took. */
const out = async (p, ms = 40000) => { const t = Date.now(); while (Date.now() - t < ms) { if (/sign-in|unlock/.test(p.url())) return `out after ${Date.now() - t} ms at ${new URL(p.url()).pathname}: ` + (await text(p, 260, 'body')); await sleep(100); } throw new Error('still in after ' + ms + ' ms: ' + p.url()); };
const act = async (name, sure) => { await row().getByRole('button', { name }).click(); await sleep(400); const d = s.getByRole('alertdialog').or(s.getByRole('dialog')).filter({ hasNotText: "Confirm it's you" }); if (sure && (await d.first().isVisible())) { say('   asks:', (await d.first().innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 400)); await d.first().getByRole('button', { name: sure }).click(); } await proof(s, 'sam'); };
await step('S-06 sign out everywhere', async () => { const d = await ensure('dan', '/vault'); await act(/^Sign out everywhere|Sign .* out everywhere/, /sign out/i); return out(d); });
await step('S-06 disable', async () => { const d = await ensure('dan', '/vault'); await act(/Disable/, /disable/i); const o = await out(d); await shot(s, 's06-disabled'); return o + ' || ' + (await state()); });
await step('S-06 a disabled account does not sign in', async () => { const d = await person('dan', { fresh: true }); await signIn('dan', { noWait: true }).catch((e) => e); await sleep(2500); await shot(P.dan, 's06-refused'); if (/vault/.test(P.dan.url())) throw new Error('signed in'); return text(P.dan, 400, 'body'); });
await step('S-06 enable, and it signs in again', async () => { await act(/Enable/, /enable/i); await sleep(600); const d = await person('dan', { fresh: true }); await signIn('dan'); await ensure('dan', '/vault'); return P.dan.url() + ' || ' + (await state()); });
await step('S-06 reset two-step login: the person signs in with the password alone and is asked to set it up again', async () => {
  // Noa has an authenticator app; Dan gets one through s12-two-step.js in a full run
  const who = globalThis.resetWho ?? 'noa', r = s.getByRole('region', { name: 'Users', exact: true }).getByRole('row', { name: new RegExp(st.people[who].email.replace('.', '\\.')) }).first();
  const before = await r.innerText(); await r.getByRole('button', { name: /Reset two-step/ }).click(); await sleep(400); const d = s.getByRole('alertdialog').or(s.getByRole('dialog')).filter({ hasNotText: "Confirm it's you" }); if (await d.first().isVisible()) { say('   asks:', (await d.first().innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 300)); await d.first().getByRole('button', { name: /reset/i }).click(); }
  await proof(s, 'sam'); await sleep(900); await person(who, { fresh: true }); await signIn(who, { noCode: true }); await sleep(2500); await shot(P[who], 's06-reset'); return (await r.innerText()).replace(/\s*\n+\s*/g, ' | ') + ' || ' + P[who].url() + ' ' + (await text(P[who], 400, 'body'));
});
await step('S-06 erase an account', async () => {
  const d = await person('dan', { fresh: true }); await signIn('dan'); await ensure('dan', '/vault'); await row().getByRole('button', { name: /Erase/ }).click(); await sleep(500); await shot(s, 's06-erase');
  const q = s.getByRole('alertdialog').or(s.getByRole('dialog')).filter({ hasNotText: "Confirm it's you" }).first(); say('   asks:', (await q.innerText()).replace(/\s*\n+\s*/g, ' | ').slice(0, 500));
  const box = q.getByRole('textbox'); if (await box.count()) await box.first().fill('dan@example.co'); await q.getByRole('button', { name: /erase|delete/i }).last().click(); await proof(s, 'sam'); const o = await out(P.dan); await sleep(800);
  if (/dan@example/.test(await s.getByRole('region', { name: 'Users', exact: true }).innerText())) throw new Error('still listed'); return o;
});
