// S-18: Kai invites Una to a space again after she said no. SPACE is the path of a space of Kai's that Una declined (s18-decline.js).
const space = process.env.SPACE ?? st.sharedSpace; if (!space) throw new Error('Set SPACE to the path of a space that Una declined');
const u = await ensure('una', '/spaces'), k = await ensure('kai', space); await sleep(1500); const km = k.locator('main'), um = u.locator('main');
await click(k, 'Invite people'); await sleep(400); await km.getByRole('textbox', { name: 'Email' }).fill('una@example.dev'); await km.locator('form label:has(input[type=checkbox])').first().click(); await shot(k, 's18-again', false); await click(k, 'Send the invitation');
await until('invited again', async () => { const t = await km.innerText(); return !/Declined/.test(t) && /Invited/.test(t); }, 15000);
await until('una is asked again', async () => /Invited|Invitation from/.test(await um.innerText()), 15000); say((await um.innerText()).slice(0, 400).replace(/\n+/g, ' | '));
await shot(k, 's18-again2', false);
await um.getByRole('button', { name: /^Open / }).last().click(); await sleep(2500); say((await um.innerText()).slice(0, 600).replace(/\n+/g, ' | '));
await click(u, 'Decline'); await sleep(500); await click(u.getByRole('dialog'), 'Decline');
await until('kai sees Declined live', async () => /Declined/.test(await km.innerText()), 15000); await shot(k, 's18-declined', false);
await click(km.getByRole('row', { name: /Una/ }), 'Remove'); await sleep(600); say((await k.getByRole('dialog').innerText().catch(() => 'no dialog')).replace(/\n+/g, ' | ')); await click(k.getByRole('dialog'), 'Remove'); await until('taken off the list', async () => !/una@example/.test(await km.innerText()), 15000);
