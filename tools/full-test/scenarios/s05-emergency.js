// S-05: Sam names Robin as emergency contact, Robin accepts, Sam confirms with the number groups.
const s = await ensure('sam', '/vault'), r = await ensure('robin', '/vault');
const tail = async (p, from, n = 900) => { const t = await text(p, 9000); const i = t.indexOf(from); return i < 0 ? 'NOT THERE: ' + from + ' in ' + t.slice(-500) : t.slice(i, i + n); };
await step('S-05 make a login to read later', async () => { await go(s, '/vault/new?type=login', 900); await fill(s, 'Name', 'Bank'); await fill(s, 'Username', 'sam.r'); await fill(s, 'Password', 'S3cret-for-the-bank'); await click(s, 'Save'); await sleep(1500); return s.url(); });
await step('S-05 invite Robin', async () => { await go(s, '/security', 900); await click(s, 'Add a contact'); await fill(s, 'Their email', st.people.robin.email); await fill(s, 'Days to wait, 1 to 90', '1'); await click(s, 'Send the invitation'); await proof(s, 'sam'); await sleep(1200); return tail(s, 'Emergency access', 700); });
await step('S-05 Robin gets a mail', async () => { const m = await mail(st.people.robin.email, /emergency/i); return m.subject + ' :: ' + m.body.split('\n\n').slice(1, 6).join(' ').replace(/\n/g, ' ').slice(0, 600); });
await step('S-05 Robin accepts', async () => { await go(r, '/security', 1200); say(await tail(r, 'Emergency access', 900)); const b = r.getByRole('button', { name: /Accept/ }).first(); await b.click(); await sleep(1500); return tail(r, 'Emergency access', 900); });
await shot(r, 's05-robin');
