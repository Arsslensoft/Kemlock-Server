// How the admin console words an event of the log. Every row gets words: an action code has its
// message, and a code this build doesn't know yet is read out from its parts.
import type { AdminEvent } from '@/api/admin';
import { type MessageId, type Values, messages } from '@/i18n';

// Every action code the server writes to the event log. The keys are written as template literals
// so the message-id check in i18n.test.ts, which reads quoted strings, doesn't take an action code
// such as `item.put` for a message id.
const ACTIONS: Record<string, MessageId> = {
  // Items and their files
  [`item.put`]: 'admin.events.action.itemPut',
  [`item.delete`]: 'admin.events.action.itemDelete',
  [`item.batch`]: 'admin.events.action.itemBatch',
  [`attachment.upload`]: 'admin.events.action.attachmentUpload',
  [`attachment.delete`]: 'admin.events.action.attachmentDelete',
  [`dedup.matching-on`]: 'admin.events.action.dedupOn',
  [`dedup.matching-off`]: 'admin.events.action.dedupOff',
  // Sign-ins and sessions
  [`auth.sign_in`]: 'admin.events.action.signIn',
  [`auth.passkey_sign_in`]: 'admin.events.action.signInPasskey',
  [`auth.sso_sign_in`]: 'admin.events.action.signInSso',
  [`auth.sso_logout`]: 'admin.events.action.signOutSso',
  [`auth.device_approval`]: 'admin.events.action.signInApproved',
  [`auth.device_key`]: 'admin.events.action.signInDeviceKey',
  [`auth.two_step_recovered`]: 'admin.events.action.twoStepRecovered',
  [`auth.refresh_reuse`]: 'admin.events.action.refreshReuse',
  [`auth.refresh_key_mismatch`]: 'admin.events.action.refreshKeyMismatch',
  [`auth.refresh_disabled`]: 'admin.events.action.refreshDisabled',
  [`auth.refresh_stamp_changed`]: 'admin.events.action.refreshStampChanged',
  // Passkeys
  [`passkey.register`]: 'admin.events.action.passkeyRegister',
  [`passkey.delete`]: 'admin.events.action.passkeyDelete',
  [`passkey.wrap`]: 'admin.events.action.passkeyWrap',
  // Accounts
  [`account.export`]: 'admin.events.action.accountExport',
  [`account.erase_scheduled`]: 'admin.events.action.accountEraseScheduled',
  [`account.erased`]: 'admin.events.action.accountErased',
  [`account.keys_enrolled`]: 'admin.events.action.keysEnrolled',
  [`account.recovery_kit_created`]: 'admin.events.action.recoveryKitCreated',
  [`account.recovery_kit_regenerated`]: 'admin.events.action.recoveryKitRegenerated',
  [`account.recovery_kit_removed`]: 'admin.events.action.recoveryKitRemoved',
  [`account.sso_created`]: 'admin.events.action.ssoJoined',
  [`account.two_step_added`]: 'admin.events.action.twoStepAdded',
  [`account.recovery_code_made`]: 'admin.events.action.recoveryCodeMade',
  [`account.recovery_code_shown`]: 'admin.events.action.recoveryCodeShown',
  [`account.two_step_removed`]: 'admin.events.action.twoStepRemoved',
  [`account.name_changed`]: 'admin.events.action.nameChanged',
  [`account.password_changed`]: 'admin.events.action.passwordChanged',
  [`account.email_change_requested`]: 'admin.events.action.emailChangeRequested',
  [`account.email_changed`]: 'admin.events.action.emailChanged',
  [`incident.export`]: 'admin.events.action.incidentExport',
  // Devices
  [`device.approval_approved`]: 'admin.events.action.deviceApproved',
  [`device.approval_denied`]: 'admin.events.action.deviceDenied',
  [`device.sign_out`]: 'admin.events.action.deviceSignOut',
  [`device.untrust`]: 'admin.events.action.deviceUntrust',
  // Sends
  [`send.create`]: 'admin.events.action.sendCreate',
  [`send.update`]: 'admin.events.action.sendUpdate',
  [`send.upload`]: 'admin.events.action.sendUpload',
  [`send.delete`]: 'admin.events.action.sendDelete',
  // Spaces
  [`space.create`]: 'admin.events.action.spaceCreate',
  [`space.member.invite`]: 'admin.events.action.spaceInvite',
  [`space.member.sso-invite`]: 'admin.events.action.spaceSsoInvite',
  [`space.member.accept`]: 'admin.events.action.spaceAccept',
  [`space.member.confirm`]: 'admin.events.action.spaceConfirm',
  [`space.member.role`]: 'admin.events.action.spaceRole',
  [`space.member.revoke`]: 'admin.events.action.spaceRevoke',
  [`space.member.restore`]: 'admin.events.action.spaceRestore',
  [`space.member.remove`]: 'admin.events.action.spaceRemove',
  [`space.collection.create`]: 'admin.events.action.collectionCreate',
  [`space.collection.edit`]: 'admin.events.action.collectionEdit',
  [`space.collection.delete`]: 'admin.events.action.collectionDelete',
  [`space.grant`]: 'admin.events.action.spaceGrant',
  [`space.grant.revoke`]: 'admin.events.action.spaceGrantRevoke',
  [`space.group.create`]: 'admin.events.action.groupCreate',
  [`space.group.edit`]: 'admin.events.action.groupEdit',
  [`space.group.delete`]: 'admin.events.action.groupDelete',
  [`space.policies.update`]: 'admin.events.action.spacePolicies',
  [`space.keys.replace`]: 'admin.events.action.spaceKeys',
  [`space.recovery.enrol`]: 'admin.events.action.spaceRecoveryEnrol',
  [`space.recovery.withdraw`]: 'admin.events.action.spaceRecoveryWithdraw',
  [`space.recovery.read`]: 'admin.events.action.spaceRecoveryRead',
  [`space.chain.append`]: 'admin.events.action.chainAppend',
  [`space.chain.pending.drop`]: 'admin.events.action.chainDrop',
  // Emergency access
  [`emergency.invite`]: 'admin.events.action.emergencyInvite',
  [`emergency.accept`]: 'admin.events.action.emergencyAccept',
  [`emergency.confirm`]: 'admin.events.action.emergencyConfirm',
  [`emergency.initiate`]: 'admin.events.action.emergencyInitiate',
  [`emergency.approve`]: 'admin.events.action.emergencyApprove',
  [`emergency.approve_due`]: 'admin.events.action.emergencyApproveDue',
  [`emergency.reject`]: 'admin.events.action.emergencyReject',
  [`emergency.revoke`]: 'admin.events.action.emergencyRevoke',
  [`emergency.release`]: 'admin.events.action.emergencyRelease',
  [`emergency.read_items`]: 'admin.events.action.emergencyReadItems',
  [`emergency.read_file`]: 'admin.events.action.emergencyReadFile',
  // Federation
  [`federation.erasure_forwarded`]: 'admin.events.action.federationErasureForwarded',
  [`federation.vault_erased`]: 'admin.events.action.federationVaultErased',
  [`federation.waiting_resumed`]: 'admin.events.action.federationResumed',
  [`federation.waiting_cancelled`]: 'admin.events.action.federationCancelled',
  // Admin console
  [`admin.user.disable`]: 'admin.events.action.userDisabled',
  [`admin.user.enable`]: 'admin.events.action.userEnabled',
  [`admin.user.allow`]: 'admin.events.action.userAllowed',
  [`admin.user.give_back`]: 'admin.events.action.userGivenBack',
  [`admin.user.delete`]: 'admin.events.action.userErased',
  [`admin.user.sign_out`]: 'admin.events.action.userSignOut',
  [`admin.user.reset_two_step`]: 'admin.events.action.userResetTwoStep',
  [`admin.user.cancel_erasure`]: 'admin.events.action.userCancelErasure',
  [`admin.invite.create`]: 'admin.events.action.inviteCreate',
  [`admin.invite.resend`]: 'admin.events.action.inviteResend',
  [`admin.invite.revoke`]: 'admin.events.action.inviteRevoke',
  [`admin.space.change_owner`]: 'admin.events.action.spaceChangeOwner',
  [`admin.settings.update`]: 'admin.events.action.settingsUpdate',
  [`admin.sso.update`]: 'admin.events.action.ssoUpdate',
  [`admin.sso.domain_add`]: 'admin.events.action.ssoDomainAdd',
  [`admin.sso.domain_verify`]: 'admin.events.action.ssoDomainVerify',
  [`admin.sso.domain_remove`]: 'admin.events.action.ssoDomainRemove',
  [`admin.sso.domain_missing`]: 'admin.events.action.ssoDomainMissing',
  [`admin.sso.domain_lapsed`]: 'admin.events.action.ssoDomainLapsed',
  [`admin.custom_field.create`]: 'admin.events.action.fieldCreate',
  [`admin.custom_field.update`]: 'admin.events.action.fieldUpdate',
  [`admin.custom_field.delete`]: 'admin.events.action.fieldDelete',
  [`admin.custom_field.allow_own`]: 'admin.events.action.fieldAllowOwn',
  [`admin.compliance.log`]: 'admin.events.action.complianceLog',
  [`admin.compliance.update`]: 'admin.events.action.complianceUpdate',
  [`admin.push-relay.enable`]: 'admin.events.action.pushRelayOn',
  [`admin.push-relay.disable`]: 'admin.events.action.pushRelayOff',
  [`admin.events.export`]: 'admin.events.action.eventsExport',
  [`account.keys_rotated`]: 'admin.events.action.keysRotated',
  [`account.opaque_epoch_rekeyed`]: 'admin.events.action.signInRekeyed',
  [`account.passkey_added`]: 'admin.events.action.stepKeyAdded',
  [`account.passkey_removed`]: 'admin.events.action.stepKeyRemoved',
  [`account.password_removed`]: 'admin.events.action.passwordRemoved',
  [`account.sso_linked`]: 'admin.events.action.ssoLinked',
  [`account.web_vault_policy_changed`]: 'admin.events.action.webVaultPolicy',
  [`device.evicted`]: 'admin.events.action.deviceEvicted',
  [`device.other_sessions_end`]: 'admin.events.action.deviceOthersOut',
  [`device.session_end`]: 'admin.events.action.deviceSessionEnd',
  [`federation.admin.address_approve`]: 'admin.events.action.fedAddressApprove',
  [`federation.admin.address_refuse`]: 'admin.events.action.fedAddressRefuse',
  [`federation.admin.check`]: 'admin.events.action.fedCheck',
  [`federation.admin.consistency`]: 'admin.events.action.fedConsistency',
  [`federation.admin.contest_clear`]: 'admin.events.action.fedContestClear',
  [`federation.admin.demotion_accept`]: 'admin.events.action.fedDemotionAccept',
  [`federation.admin.demotion_refuse`]: 'admin.events.action.fedDemotionRefuse',
  [`federation.admin.identity_revoke`]: 'admin.events.action.fedIdentityRevoke',
  [`federation.admin.identity_rotate`]: 'admin.events.action.fedIdentityRotate',
  [`federation.admin.kem_rotate`]: 'admin.events.action.fedKemRotate',
  [`federation.admin.logs`]: 'admin.events.action.fedLogs',
  [`federation.admin.mismatch_keep_blocking`]: 'admin.events.action.fedKeepBlocking',
  [`federation.admin.offer_accept`]: 'admin.events.action.fedOfferAccept',
  [`federation.admin.offer_decline`]: 'admin.events.action.fedOfferDecline',
  [`federation.admin.pairing_cancel`]: 'admin.events.action.fedPairingCancel',
  [`federation.admin.pairing_code`]: 'admin.events.action.fedPairingCode',
  [`federation.admin.pairing_confirm`]: 'admin.events.action.fedPairingConfirm',
  [`federation.admin.pairing_start`]: 'admin.events.action.fedPairingStart',
  [`federation.admin.peer_remove`]: 'admin.events.action.fedPeerRemove',
  [`federation.admin.peer_revoke`]: 'admin.events.action.fedPeerRevoke',
  [`federation.admin.peer_unpair`]: 'admin.events.action.fedPeerUnpair',
  [`federation.admin.peer_unpair_asked`]: 'admin.events.action.fedPeerUnpairAsked',
  [`federation.admin.peer_unpair_anyway_asked`]: 'admin.events.action.fedPeerUnpairAnywayAsked',
  [`federation.admin.peer_unpair_anyway`]: 'admin.events.action.fedPeerUnpairAnyway',
  [`federation.admin.peer_unpair_anyway_refused`]: 'admin.events.action.fedPeerUnpairAnywayRefused',
  [`federation.admin.peer_unpair_refused`]: 'admin.events.action.fedPeerUnpairRefused',
  [`federation.admin.rotation_accept`]: 'admin.events.action.fedRotationAccept',
  [`federation.admin.rotation_refuse`]: 'admin.events.action.fedRotationRefuse',
  [`federation.admin.suites`]: 'admin.events.action.fedSuites',
  [`federation.admin.vault_policy`]: 'admin.events.action.fedVaultPolicy',
  [`federation.admin.vault_promote`]: 'admin.events.action.fedVaultPromote',
  [`space.change-password-clear`]: 'admin.events.action.changePasswordClear',
  [`space.change-password-request`]: 'admin.events.action.changePasswordRequest',
  [`space.keys.reseal`]: 'admin.events.action.spaceKeysReseal',
  [`space.report-meta.put`]: 'admin.events.action.spaceReportMeta',
  [`admin.reports.accounts.view`]: 'admin.events.action.accountsReportView',
  [`admin.reports.accounts.export`]: 'admin.events.action.accountsReportExport',
  [`admin.reset`]: 'admin.events.action.adminReset',
};

// The areas of an action code's first part, for a code this build doesn't word yet.
const AREAS: Record<string, MessageId> = {
  auth: 'admin.events.kind.signIn',
  item: 'admin.events.kind.item',
  space: 'admin.events.kind.space',
  send: 'admin.events.kind.send',
  device: 'admin.events.kind.device',
  account: 'admin.events.kind.account',
  admin: 'admin.events.kind.admin',
  federation: 'admin.events.kind.federation',
  passkey: 'admin.events.area.passkey',
  emergency: 'admin.events.area.emergency',
  attachment: 'admin.events.area.attachment',
  dedup: 'admin.events.area.dedup',
  incident: 'admin.events.area.incident',
};

function own<V>(record: Record<string, V>, key: string | number): V | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

/** The message that words an action code, or nothing for a code this build doesn't know. */
export function actionMessage(action: string): MessageId | undefined {
  return own(ACTIONS, action);
}

/** A message and its values, to hand to `t`; a value may itself be a message, formatted first. */
export interface Words {
  id: MessageId;
  values?: Record<string, string | number | Words>;
}

export interface EventText {
  words: Words;
  /** What the event was about, as an id or address to show beside the words; null for nothing. */
  target: string | null;
  /** What changed, in words, where the server's note is a list of codes. */
  details?: Words[];
}

/** The longest read-out of a code this build doesn't word. */
const MAX_WHAT = 60;

/**
 * Reads a code such as `space.member.kick` out as its area and the rest in words. Only letters and
 * digits are kept, the separators become spaces, and the read-out is cut short: a code is the
 * server's, but it is shown as text, so nothing in it may read as markup or run on.
 */
function unknownText(action: string): Words {
  const code = action.replace(/[^A-Za-z0-9._-]/g, '');
  const dot = code.indexOf('.');
  const head = dot < 0 ? '' : code.slice(0, dot);
  const rest = dot < 0 ? code : code.slice(dot + 1);
  const words = rest.replace(/[._-]+/g, ' ').trim() || code.replace(/[._-]+/g, ' ').trim();
  const what = words.length > MAX_WHAT ? `${words.slice(0, MAX_WHAT)}…` : words || '?';
  const area = own(AREAS, head);
  return { id: 'admin.events.other', values: { area: { id: area ?? 'admin.events.area.other' }, what } };
}

/** Words the server's `<space>: confirm,seal (head 5)`; nothing for any other shape. */
function chainChanges(note: string | null): Omit<EventText, 'words'> | undefined {
  const [, space, kinds] = /^([0-9a-f-]+): ([a-z,-]+) \(head \d+\)$/.exec(note ?? '') ?? [];
  if (!space || !kinds) return undefined;
  const details = [...new Set(kinds.split(','))].map((kind) => ({
    id: 'admin.events.chain' as const,
    // A select's cases can't hold a hyphen.
    values: { kind: kind.replaceAll('-', '_') },
  }));
  return { target: space, details };
}

/** Words the server's `key: was -> now; other_key`; nothing when any part is not of that shape. */
function settingChanges(note: string | null): Omit<EventText, 'words'> | undefined {
  const details: Words[] = [];
  for (const part of (note ?? '').split('; ')) {
    const [, key, was, now] = /^([a-z0-9_]+)(?:: (.*?) -> (.*))?$/.exec(part) ?? [];
    if (!key) return undefined;
    const name = `admin.settings.key.${key}`;
    const setting = Object.hasOwn(messages, name) ? { id: name as MessageId } : key;
    const change =
      now === undefined
        ? 'hidden'
        : now === 'true'
          ? 'on'
          : now === 'false'
            ? 'off'
            : now === '(unset)'
              ? 'cleared'
              : was === '(unset)'
                ? 'set'
                : 'changed';
    details.push({ id: `admin.events.setting.${change}`, values: { setting, was: was ?? '', now: now ?? '' } });
  }
  return { target: null, details };
}

/** The words for an event of the log, and what it was about. */
export function eventText(event: Pick<AdminEvent, 'action' | 'target'>): EventText {
  const id = actionMessage(event.action);
  const detailed =
    event.action === `space.chain.append`
      ? chainChanges(event.target)
      : event.action === `admin.settings.update`
        ? settingChanges(event.target)
        : undefined;
  if (id) return { words: { id }, target: event.target, ...detailed };
  return { words: unknownText(event.action), target: event.target };
}

/** Formats words with `t`, the messages among the values first. */
export function format(words: Words, t: (id: MessageId, values?: Values) => string): string {
  if (!words.values) return t(words.id);
  const values: Values = {};
  for (const [name, value] of Object.entries(words.values)) {
    values[name] = typeof value === 'object' ? format(value, t) : value;
  }
  return t(words.id, values);
}
