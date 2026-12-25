// X-14: one device is signed out from Devices on W, by its own row's menu. Default P; the others stay signed in.
// P shows "Sync has stopped" (its next read answers 401); its own vault stays open under the phone's lock.
const name = globalThis.X14 ?? 'Klavidor on Android', k = await ensure('kai', '/devices'); await go(k, '/devices', 1500); const m = k.locator('main');
await step('X-14 sign out ' + name, async () => {
  const others = (await m.innerText()).split('\n').filter((l) => /^(This browser|Klavidor (on|·)|Web vault,)/.test(l)).length;
  await m.getByRole('button', { name: new RegExp(name) }).last().click(); await k.getByRole('menuitem', { name: /Sign out/ }).click(); await sleep(400);
  const d = k.getByRole('alertdialog').or(k.getByRole('dialog')); const said = (await d.innerText()).replace(/\s+/g, ' '); await k.screenshot({ path: W + '/shots/x14.png' }); await d.getByRole('button', { name: /Sign out/ }).last().click();
  await until('it is gone from the list', async () => !(await m.innerText()).includes(name), 15000);
  const left = (await m.innerText()).split('\n').filter((l) => /^(This browser|Klavidor (on|·)|Web vault,)/.test(l)).length; if (left !== others - 1) throw new Error(`${others} devices before, ${left} after`);
  return new Date().toISOString() + ' | ' + said;
});
