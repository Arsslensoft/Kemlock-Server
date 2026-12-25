import { IntlMessageFormat } from 'intl-messageformat';
import { describe, expect, it } from 'vitest';
import { type MessageId, type Values, messages } from '@/i18n';
import { actionMessage, eventText, format } from './eventText';

function t(id: MessageId, values?: Values): string {
  return String(new IntlMessageFormat(messages[id] as string, 'en').format(values));
}

function words(action: string, target: string | null = null): string {
  return format(eventText({ action, target }).words, t);
}

// Every action code the server writes to the event log (`action:` and `.record("…")` in crates/).
// A code added there and not here is still worded, from its parts, but not as well.
const SERVER_ACTIONS = [
  'account.erase_scheduled', 'account.erased', 'account.export', 'account.keys_enrolled',
  'account.recovery_code_made', 'account.recovery_code_shown',
  'account.recovery_kit_created', 'account.recovery_kit_regenerated', 'account.recovery_kit_removed',
  'account.sso_created', 'account.two_step_added', 'account.two_step_removed',
  'account.name_changed', 'account.password_changed', 'account.email_change_requested',
  'account.email_changed',
  'admin.custom_field.create', 'admin.custom_field.update', 'admin.custom_field.delete',
  'admin.custom_field.allow_own',
  'device.untrust',
  'admin.compliance.log', 'admin.compliance.update', 'admin.events.export', 'admin.invite.create',
  'admin.invite.resend', 'admin.invite.revoke', 'admin.push-relay.disable',
  'admin.push-relay.enable', 'admin.reset', 'admin.settings.update', 'admin.space.change_owner',
  'admin.sso.domain_add', 'admin.sso.domain_lapsed', 'admin.sso.domain_missing',
  'admin.sso.domain_remove', 'admin.sso.domain_verify', 'admin.sso.update',
  'admin.user.cancel_erasure', 'admin.user.delete', 'admin.user.disable', 'admin.user.enable',
  'admin.user.reset_two_step', 'admin.user.sign_out',
  'attachment.delete', 'attachment.upload',
  'auth.device_approval', 'auth.device_key', 'auth.passkey_sign_in',
  'auth.refresh_disabled', 'auth.refresh_key_mismatch', 'auth.refresh_reuse',
  'auth.refresh_stamp_changed', 'auth.sign_in', 'auth.sso_logout', 'auth.sso_sign_in',
  'auth.two_step_recovered',
  'dedup.matching-off', 'dedup.matching-on',
  'device.approval_approved', 'device.approval_denied', 'device.sign_out',
  'emergency.accept', 'emergency.approve', 'emergency.approve_due', 'emergency.confirm',
  'emergency.initiate', 'emergency.invite', 'emergency.read_file', 'emergency.read_items',
  'emergency.reject', 'emergency.release',
  'emergency.revoke',
  'federation.erasure_forwarded', 'federation.vault_erased', 'federation.waiting_cancelled',
  'federation.waiting_resumed',
  'incident.export',
  'item.batch', 'item.delete', 'item.put',
  'passkey.delete', 'passkey.register', 'passkey.wrap',
  'send.create', 'send.delete', 'send.update', 'send.upload',
  'space.chain.append', 'space.chain.pending.drop', 'space.collection.create',
  'space.collection.delete', 'space.collection.edit', 'space.create', 'space.grant',
  'space.grant.revoke', 'space.group.create', 'space.group.delete', 'space.group.edit',
  'space.keys.replace', 'space.member.accept', 'space.member.confirm', 'space.member.invite',
  'space.member.remove', 'space.member.restore', 'space.member.revoke', 'space.member.role',
  'space.member.sso-invite', 'space.policies.update', 'space.recovery.enrol', 'space.recovery.read',
  'space.recovery.withdraw',
];

describe('eventText', () => {
  it('has a message for every action the server writes', () => {
    expect(SERVER_ACTIONS.filter((action) => actionMessage(action) === undefined)).toEqual([]);
  });

  it('words the codes the console showed raw', () => {
    expect(words('auth.passkey_sign_in')).toBe('Signed in with a passkey');
    expect(words('passkey.register')).toBe('Added a passkey');
    expect(words('auth.sign_in')).toBe('Signed in');
    expect(words('account.two_step_added')).toBe('Added a two-step login method');
  });

  it("words what changed in a space and in the settings, not the server's codes", () => {
    const said = (action: string, target: string) => eventText({ action, target }).details?.map((d) => format(d, t));
    const space = '3f6a1c2e-0000-4000-8000-0000000091b4';
    expect(said('space.chain.append', `${space}: confirm,seal (head 5)`)).toEqual(['member confirmed', 'keys shared']);
    expect(eventText({ action: 'space.chain.append', target: `${space}: group-members (head 2)` }).target).toBe(space);
    expect(said('space.chain.append', `${space}: group-members (head 2)`)).toEqual(['group members changed']);
    expect(said('admin.settings.update', 'kemlock_push_relay: true -> false; smtp_password')).toEqual([
      'Register with the push relay: turned off',
      'SMTP password: changed',
    ]);
    expect(said('admin.settings.update', 'smtp_host: (unset) -> mail.example.co')).toEqual([
      'SMTP server: set to mail.example.co',
    ]);
    // A note of another shape is shown as it came.
    expect(said('admin.settings.update', 'something else entirely')).toBeUndefined();
  });

  it('keeps the target of an ordinary event', () => {
    expect(eventText({ action: 'passkey.register', target: 'c691' }).target).toBe('c691');
  });

  it("doesn't take an object's own property names for actions", () => {
    expect(actionMessage('toString')).toBeUndefined();
    expect(words('constructor')).toBe('Other: constructor');
  });

  it('reads a code it has no message for out of its parts', () => {
    expect(words('space.member.kick')).toBe('Spaces: member kick');
    expect(words('auth.magic_link')).toBe('Sign-ins: magic link');
    expect(words('passkey.rename')).toBe('Passkeys: rename');
    expect(words('backup.drill-done')).toBe('Other: drill done');
    expect(words('heartbeat')).toBe('Other: heartbeat');
  });

  it('reads out only letters and digits of an unknown code, and cuts a long one short', () => {
    expect(words('space.<img src=x onerror=alert(1)>')).toBe('Spaces: imgsrcxonerroralert1');
    expect(words('x.{what}')).toBe('Other: what');
    expect(words('<script>')).toBe('Other: script');
    expect(words('...')).toBe('Other: ?');
    expect(words(`item.${'a'.repeat(500)}`)).toBe(`Items: ${'a'.repeat(60)}…`);
  });
});
