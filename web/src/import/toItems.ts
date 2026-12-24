// An import batch as Klavidor items: the plaintext JSON each one is sealed from. The member names are
// those of the Klavidor app's models (kemlock-core lib/models), which the web vault reads too: a
// note's name is `title` (and `name`), item notes are `note`, a favourite is `pinned`, old
// passwords are `previousPasswords`, and `addedAt` is in epoch ms.
import type { SshMaterial } from '@/features/vault/forms/keyMaterial';
import { writeLinks } from '@/features/vault/links';
import type { ItemData } from '@/features/vault/vault';
import { writeWebsites, type WebsiteRule } from '@/features/vault/websites';
import type {
  BatchField,
  BatchMeta,
  BatchPasskey,
  ImportBatch,
  ImportFormat,
  SkipReasonName,
  UriMatchName,
} from './contract';
import { codeMembers, parseOtp } from './otpLink';
import { restoreItems } from './restore';

export interface NewItem {
  id: string;
  kind: string;
  data: ItemData;
  /** The id it has in a Klavidor export, which says the same entry on every reading. */
  origin?: string;
}

/**
 * Why something of the file is not in the vault as it was: the reader's reasons, a `file` that
 * can't be attached, a `code` whose codes can't be made here, an SSH `key` kept as a note, and an
 * entry too `large` to be saved.
 */
export type LeftReason = SkipReasonName | 'file' | 'code' | 'key' | 'large';

export interface LeftOut {
  /** The entry's or file's name, never a secret; empty when it has none. */
  name: string;
  reason: LeftReason;
}

export interface Conversion {
  items: NewItem[];
  /** Things a person should know before importing: files left behind, entries skipped. */
  warnings: Array<{
    code: 'files' | 'skipped' | 'limit' | 'large' | 'spaces' | 'folders' | 'codes' | 'keys' | 'references';
    count: number;
  }>;
  /** What the warnings count, by name. */
  left?: LeftOut[];
  /** The mark of the file read (`sourceMark`), so that an import of it can be run again. */
  source?: string;
}

const MATCH: Record<UriMatchName, WebsiteRule['match']> = {
  'base-domain': 'domain',
  host: 'host',
  'starts-with': 'startsWith',
  exact: 'exact',
  'regular-expression': 'regex',
  never: 'never',
};

const DOCUMENT_TYPES: Record<string, string> = {
  passport: 'passport',
  'drivers-licence': 'driversLicence',
  'id-card': 'idCard',
  'tax-number': 'taxNumber',
};

/** The type a document is stored as (kemlock-core `IdentityDocumentType`). */
export function documentType(kind: string): string {
  return DOCUMENT_TYPES[kind] ?? (Object.values(DOCUMENT_TYPES).includes(kind) ? kind : 'other');
}

/** The app each format comes from, as `kemlock_import::Format::source_name` names it (Chrome, not Chrome CSV). */
const SOURCE_NAME: Record<ImportFormat, string> = {
  'chrome-csv': 'Chrome',
  'safari-csv': 'Safari',
  'firefox-csv': 'Firefox',
  'bitwarden-json': 'Bitwarden',
  'bitwarden-csv': 'Bitwarden',
  'last-pass-csv': 'LastPass',
  'one-password-pux': '1Password',
  'one-password-csv': '1Password',
  'dashlane-zip': 'Dashlane',
  'dashlane-csv': 'Dashlane',
  'nord-pass-csv': 'NordPass',
  'keeper-json': 'Keeper',
  'proton-pass-json': 'Proton Pass',
  'proton-pass-zip': 'Proton Pass',
  'proton-pass-pgp': 'Proton Pass',
  kdbx: 'KeePass',
  'enpass-json': 'Enpass',
  'robo-form-csv': 'RoboForm',
};

/**
 * The `source` of a login made from a file of `format`, as the Klavidor app writes it: a login read
 * from a CSV file is `csv`, any other is named for the app it came from. It is never `autofill`, which
 * says a login was saved by AutoFill: the security reports count every other source as imported.
 */
export function sourceOf(format: ImportFormat): string {
  return format.endsWith('-csv') ? 'csv' : SOURCE_NAME[format];
}

function iso(ms: number | null | undefined): string | undefined {
  return typeof ms === 'number' ? new Date(ms).toISOString() : undefined;
}

/**
 * Fields every kind carries: folder, favourite, dates, tags. Absent values are left out. The folder
 * is a tag as well: the apps show tags, and none of them shows a folder.
 */
function common(batch: ImportBatch, meta: BatchMeta, now: Date): ItemData {
  const out: ItemData = {
    updatedAt: iso(meta.modified_ms) ?? now.toISOString(),
    addedAt: meta.created_ms ?? meta.modified_ms ?? now.getTime(),
  };
  const folder = meta.folder === null ? undefined : batch.folders[meta.folder]?.path;
  if (folder) out['folder'] = folder;
  if (meta.favorite) out['pinned'] = true;
  const created = iso(meta.created_ms);
  if (created) out['createdAt'] = created;
  const tags = folder && !meta.tags.includes(folder) ? [...meta.tags, folder] : meta.tags;
  if (tags.length > 0) out['tags'] = tags;
  return out;
}

function fieldsOf(fields: BatchField[]): ItemData {
  return fields.length > 0 ? { fields: fields.map((f) => ({ name: f.name, value: f.value, kind: f.kind })) } : {};
}

function put(out: ItemData, key: string, value: string | number | null | undefined): void {
  if (value !== null && value !== undefined && value !== '') out[key] = value;
}

/** A passkey as the item of its own the apps keep (kemlock-core `Passkey`). */
export function passkeyData(
  passkey: {
    credentialId: string;
    rpId: string;
    rpName?: string | null | undefined;
    userHandle: string;
    userName: string;
    userDisplayName?: string | null | undefined;
    privateKey: string;
    algorithm: number;
  },
  name: string,
  addedAt: number,
): ItemData {
  const data: ItemData = {
    name,
    credentialId: passkey.credentialId,
    rpId: passkey.rpId,
    userHandle: passkey.userHandle,
    userName: passkey.userName,
    privateKey: passkey.privateKey,
    algorithm: passkey.algorithm,
    addedAt,
  };
  put(data, 'rpName', passkey.rpName);
  put(data, 'userDisplayName', passkey.userDisplayName);
  return data;
}

function ofBatch(passkey: BatchPasskey) {
  return {
    credentialId: passkey.credential_id,
    rpId: passkey.rp_id,
    rpName: passkey.rp_name,
    userHandle: passkey.user_handle,
    userName: passkey.user_name,
    userDisplayName: passkey.user_display_name,
    privateKey: passkey.private_key,
    algorithm: passkey.algorithm,
  };
}

/** The most an item's body may be: the server takes 1 MiB of it sealed. */
export const MAX_BODY_BYTES = 1024 * 1024 - 1024;

/**
 * The items the server would take; the others are named in `left`. One it refuses would fail its
 * whole batch, on every try.
 */
function fitting(items: NewItem[], left: LeftOut[]): NewItem[] {
  const utf8 = new TextEncoder();
  return items.filter((item) => {
    if (utf8.encode(JSON.stringify(item.data)).length <= MAX_BODY_BYTES) return true;
    const name = item.data['name'] ?? item.data['title'];
    left.push({ name: typeof name === 'string' ? name : '', reason: 'large' });
    return false;
  });
}

/** What is said of the entries the reader left out, and of those in `left` found here. */
function summary(batch: ImportBatch, left: LeftOut[], folders: number): Pick<Conversion, 'warnings' | 'left'> {
  for (const file of batch.files) left.push({ name: file.name, reason: 'file' });
  for (const skipped of batch.skipped) left.push({ name: skipped.name ?? '', reason: skipped.reason });
  const skipped = (wanted: (reason: SkipReasonName) => boolean) =>
    batch.skipped.filter((s) => wanted(s.reason)).reduce((sum, s) => sum + Math.max(1, s.count), 0);
  const counts: Conversion['warnings'] = [
    { code: 'files', count: left.filter((entry) => entry.reason === 'file').length },
    { code: 'skipped', count: skipped((reason) => reason !== 'unresolved-reference' && reason !== 'over-limit') },
    { code: 'limit', count: skipped((reason) => reason === 'over-limit') },
    { code: 'large', count: left.filter((entry) => entry.reason === 'large').length },
    { code: 'references', count: skipped((reason) => reason === 'unresolved-reference') },
    { code: 'codes', count: left.filter((entry) => entry.reason === 'code').length },
    { code: 'keys', count: left.filter((entry) => entry.reason === 'key').length },
    { code: 'spaces', count: batch.spaces.length },
    { code: 'folders', count: folders },
  ];
  return { warnings: counts.filter((warning) => warning.count > 0), ...(left.length > 0 ? { left } : {}) };
}

/**
 * Converts a batch. `newId` makes each item's id; `now` stamps what the source didn't date; `keys`
 * holds the halves of each SSH key that could be read (`readSshKeys`, ./sshKey.ts). A key with none
 * is kept as a secure note that holds its text.
 */
export function batchToItems(
  batch: ImportBatch,
  newId: () => string = () => globalThis.crypto.randomUUID(),
  now: Date = new Date(),
  keys: ReadonlyArray<SshMaterial | undefined> = [],
): Conversion {
  // A Klavidor export holds its items whole, and the reader then reads nothing else.
  if (batch.kemlock && batch.kemlock.length > 0) {
    const restored = restoreItems(batch.kemlock, newId);
    const fit = fitting(restored.items, restored.left);
    return { items: fit, ...summary(batch, restored.left, 0) };
  }

  const items: NewItem[] = [];
  const left: LeftOut[] = [];
  let folders = 0;
  const base = (meta: BatchMeta): ItemData => {
    if (meta.folder !== null && batch.folders[meta.folder]) folders += 1;
    return common(batch, meta, now);
  };

  const code = (name: string, value: string, issuer: string, label: string): ItemData => {
    const parsed = parseOtp(value);
    if (parsed) return codeMembers(parsed, issuer, label);
    // Kept as it was written, and named, so it can be set up again.
    left.push({ name, reason: 'code' });
    return { secret: value, issuer, label };
  };

  for (const login of batch.logins) {
    const id = newId();
    const rules: WebsiteRule[] = login.uris.map((u) => ({
      uri: u.uri,
      match: u.match_rule ? MATCH[u.match_rule] : 'default',
    }));
    const data: ItemData = { ...base(login.meta), name: login.name, source: sourceOf(batch.format) };
    put(data, 'username', login.username);
    put(data, 'password', login.password);
    put(data, 'note', login.notes);
    Object.assign(data, writeWebsites(rules), fieldsOf(login.fields));
    if (login.previous_passwords.length > 0) {
      data['previousPasswords'] = [...login.previous_passwords]
        .sort((a, b) => b.until_ms - a.until_ms)
        .slice(0, 5)
        .map((p) => ({ password: p.password, until: p.until_ms }));
    }
    items.push({ id, kind: 'login', data });

    // Each passkey becomes an item of its own, linked to the login both ways.
    const passkeyIds: string[] = [];
    for (const passkey of login.passkeys) {
      const passkeyId = newId();
      passkeyIds.push(passkeyId);
      items.push({
        id: passkeyId,
        kind: 'passkey',
        data: {
          ...passkeyData(ofBatch(passkey), login.name, passkey.created_ms ?? (data['addedAt'] as number)),
          links: writeLinks(null, [id]),
        },
      });
    }
    if (passkeyIds.length > 0) data['links'] = writeLinks(null, passkeyIds);

    // A login's TOTP becomes a code of its own, linked to it.
    if (login.totp) {
      items.push({
        id: newId(),
        kind: 'otp',
        data: {
          ...common(batch, login.meta, now),
          name: login.name,
          ...code(login.name, login.totp, login.name, login.username ?? ''),
          linkedLoginId: id,
        },
      });
    }
  }

  for (const entry of batch.codes) {
    const data: ItemData = { ...base(entry.meta), name: entry.name, ...code(entry.name, entry.value, entry.name, '') };
    put(data, 'note', entry.notes);
    items.push({ id: newId(), kind: 'otp', data });
  }

  for (const note of batch.notes) {
    const data: ItemData = { ...base(note.meta), title: note.name, name: note.name, text: note.text ?? '' };
    Object.assign(data, fieldsOf(note.fields));
    items.push({ id: newId(), kind: 'note', data });
  }

  for (const card of batch.cards) {
    const data: ItemData = { ...base(card.meta), name: card.name };
    put(data, 'cardholder', card.cardholder);
    put(data, 'number', card.number);
    put(data, 'brand', card.brand);
    put(data, 'expMonth', card.exp_month);
    put(data, 'expYear', card.exp_year);
    put(data, 'code', card.code);
    put(data, 'pin', card.pin);
    put(data, 'validFromMonth', card.valid_from_month);
    put(data, 'validFromYear', card.valid_from_year);
    put(data, 'note', card.notes);
    Object.assign(data, fieldsOf(card.fields));
    items.push({ id: newId(), kind: 'card', data });
  }

  for (const person of batch.identities) {
    const data: ItemData = { ...base(person.meta), name: person.name };
    put(data, 'title', person.title);
    put(data, 'givenName', person.given_name);
    put(data, 'middleName', person.middle_name);
    put(data, 'familyName', person.family_name);
    put(data, 'company', person.company);
    put(data, 'email', person.email);
    put(data, 'phone', person.phone);
    put(data, 'username', person.username);
    put(data, 'birthDate', person.birth_date);
    put(data, 'note', person.notes);
    if (person.address) {
      data['address'] = {
        lines: person.address.lines,
        city: person.address.city ?? undefined,
        region: person.address.region ?? undefined,
        postalCode: person.address.postal_code ?? undefined,
        country: person.address.country ?? undefined,
      };
    }
    if (person.documents.length > 0) {
      data['documents'] = person.documents.map((d) => ({
        id: globalThis.crypto.randomUUID(),
        type: documentType(d.kind),
        number: d.number ?? '',
        issuingCountry: d.issuing_country ?? undefined,
        issuingAuthority: d.issuing_authority ?? undefined,
        issuedOn: d.issued_on ?? undefined,
        expiresOn: d.expires_on ?? undefined,
      }));
    }
    Object.assign(data, fieldsOf(person.fields));
    items.push({ id: newId(), kind: 'identity', data });
  }

  batch.ssh_keys.forEach((key, index) => {
    const data: ItemData = { ...base(key.meta), name: key.name };
    put(data, 'note', key.notes);
    const fields = [...key.fields];
    const material = keys[index];
    if (material) {
      // `kind`, `algorithm`, `private`, `public` and `origin` as kemlock-core `VaultKey` holds them.
      Object.assign(data, { kind: 'ssh', ...material, origin: 'imported' });
      const comment = (key.public_key ?? '').trim().split(/\s+/).slice(2).join(' ');
      if (comment) fields.push({ name: 'Key comment', value: comment, kind: 'text' });
      Object.assign(data, fieldsOf(fields));
      items.push({ id: newId(), kind: 'ssh-key', data });
      return;
    }
    // Locked with a passphrase, or a kind of key the vault doesn't hold: its text is kept.
    left.push({ name: key.name, reason: 'key' });
    fields.push({ name: 'Private key', value: key.private_key, kind: 'hidden' });
    if (key.public_key) fields.push({ name: 'Public key', value: key.public_key, kind: 'text' });
    if (key.fingerprint) fields.push({ name: 'Fingerprint', value: key.fingerprint, kind: 'text' });
    const { note, ...rest } = data;
    items.push({
      id: newId(),
      kind: 'note',
      data: { ...rest, title: key.name, text: typeof note === 'string' ? note : '', ...fieldsOf(fields) },
    });
  });

  const fit = fitting(items, left);
  return { items: fit, ...summary(batch, left, folders) };
}
