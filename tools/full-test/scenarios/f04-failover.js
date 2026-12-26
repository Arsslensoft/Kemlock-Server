// F-04: the vault's home is down (its proxy answers 502). The extension saves a login: it must reach the replica within seconds, and
// the extension must say so. The extension is signed in as in f09-app-follows.js, which runs before this; the script stops and starts
// the server that is the home, so that must be a server of your own.
const { execFileSync, spawn } = await import('node:child_process'); const letter = (base) => String.fromCharCode(97 + Number(new URL(base).port) - 9443);
const uid = execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(A)}/db.sqlite3`, `select hex(id) from users where email = '${st.people.follower.email}'`], { encoding: 'utf8' }).trim();
const rows = (base) => Number(execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(base)}/db.sqlite3`, `select count(*) from items where kind = 'login' and hex(owner_id) = '${uid}'`], { encoding: 'utf8' }));
const one = (act) => { spawn(W + '/one.sh', [letter(B), act], { detached: true, stdio: 'ignore' }).unref(); }, up = async () => { try { execFileSync('curl', ['-skf', '-o', '/dev/null', B + '/kem/v1/config']); return true; } catch { return false; } };
// F-09 leaves B as the home and A as its copy.
await step('F-04 a login saved while the home is down reaches the other server', async () => {
  const had = rows(A); one('stop'); await until('the home is down', async () => !(await up())); const t0 = Date.now(), before = (await X.call('popup')).state.sync.lastSync;
  await X.call('saveLogin', { id: null, input: { name: 'Down Login ' + (t0 % 1e5), username: 'olga.down', password: 'D-pass-1', websites: ['https://down.example.com'] } });
  await until('the other server has it', async () => rows(A) === had + 1, 60000); await until('the extension says it synced', async () => { const s = (await X.call('popup')).state.sync; return s.lastSync > before && !s.running; }, 60000); return ((Date.now() - t0) / 1000).toFixed(1) + ' s';
});
await step('F-04 the home is back and gets it', async () => { one('start'); await until('it is up', up, 60000); return (await until('it has the login', async () => rows(B) === rows(A), 330000)) + ' ms'; });
