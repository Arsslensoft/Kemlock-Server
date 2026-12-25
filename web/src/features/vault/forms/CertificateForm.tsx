// A certificate: a PEM `CERTIFICATE` block, with its PKCS#8 private key when it has one. The
// vault holds it as a key entry that carries a `certificate` (the PEM text), the shape the Klavidor
// app's sync reads as the `certificate` kind.
import { zodResolver } from '@hookform/resolvers/zod';
import { useEffect, useMemo } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { useT } from '@/i18n';
import { CheckField, Field } from '@/ui/fields';
import { itemNote, noteMembers, pinMembers } from '../members';
import { CryptoWarningNotices } from '../CryptoWarningNotices';
import { certificateEndDate, warningsForCertificatePem } from '../keyWarnings';
import { type ItemData, type VaultItem, itemName } from '../vault';
import { ExtrasSections } from './ExtrasSections';
import { expiresOnDefault, expiresOnFields, expiresOnShape } from './keyExpiry';
import { extrasDefaults, extrasFields, extrasShape } from './extras';
import { type SshMaterial, fromB64, pemBlocks, readPastedSshKey } from './keyMaterial';
import { Actions, type FormProps, isPinned } from './parts';

const base = {
  name: z.string().trim().min(1, 'error.required').max(200, 'error.tooLong'),
  note: z.string().max(10000, 'error.tooLong'),
  pinned: z.boolean(),
  certificate: z.string().max(100000, 'error.tooLong'),
  privateKey: z.string().max(20000, 'error.tooLong'),
  ...expiresOnShape,
  ...extrasShape,
};

export const certificateSchema = z
  .object(base)
  .refine((v) => v.certificate.trim() !== '', { path: ['certificate'], message: 'error.required' })
  .refine((v) => v.privateKey.trim() !== '', { path: ['privateKey'], message: 'error.required' });
export const certificateEditSchema = z.object(base);
export type CertificateValues = z.infer<typeof certificateSchema>;

/** The stored PEM of a certificate item; '' when it holds none. */
function storedPem(item?: VaultItem): string {
  const pem = item?.data?.['certificate'];
  return typeof pem === 'string' ? pem : '';
}

/**
 * The `expiresOn` a certificate is saved with. The rule (docs/security-reports.md of kemlock-core,
 * section 11): it is the UTC day of the certificate's own end date when it carries one, which a client
 * that reads the certificate writes, so that date is used whenever this one can read it. Otherwise it
 * is the typed date while the item has none; once the item has one it stays as it is, because the
 * item records no author, so a date another client wrote can't be told from one typed here.
 */
export function certificateExpiresOn(values: Pick<CertificateValues, 'certificate' | 'expiresOn'>, existing?: VaultItem): string {
  const end = certificateEndDate(existing ? storedPem(existing) : (certificatePem(values.certificate) ?? ''));
  if (end !== null) return end;
  const held = expiresOnDefault(existing);
  return held !== '' ? held : values.expiresOn.trim();
}

export function certificateDefaults(item?: VaultItem): CertificateValues {
  const pem = storedPem(item);
  return {
    name: item ? itemName(item) : '',
    note: itemNote('certificate', item?.data),
    pinned: isPinned(item),
    // Kept for reading its end date: an edit does not show the certificate, and its fields don't write it.
    certificate: pem,
    privateKey: '',
    expiresOn: certificateExpiresOn({ certificate: pem, expiresOn: '' }, item),
    ...extrasDefaults(item),
  };
}

/** The PEM of the one certificate in a paste, normalised to 64-column lines; undefined if not one. */
export function certificatePem(text: string): string | undefined {
  const blocks = pemBlocks(text);
  const only = blocks.length === 1 ? blocks[0] : undefined;
  if (!only || (only.label !== 'CERTIFICATE' && only.label !== 'TRUSTED CERTIFICATE' && only.label !== 'X509 CERTIFICATE')) {
    return undefined;
  }
  try {
    if (fromB64(only.body).length === 0) return undefined;
  } catch {
    return undefined;
  }
  const lines = only.body.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

/** The key pasted with a certificate: PKCS#8, Ed25519 or ECDSA P-256; undefined if it cannot be read. */
export const certificateKey = readPastedSshKey;

/**
 * The fields a certificate form owns; undefined when the certificate cannot be read. A certificate
 * is a key entry that carries a `certificate`, so it needs the key it belongs to: the model has no
 * entry without its private half. The key's own algorithm and halves are written, as for an SSH key.
 * `existing` is the item being edited, whose key and certificate stay as they were.
 */
export function certificateFields(
  values: CertificateValues,
  existing: VaultItem | undefined,
  key?: SshMaterial,
): ItemData | undefined {
  const fields: ItemData = {
    name: values.name,
    ...noteMembers('certificate', values.note),
    ...pinMembers('certificate', values.pinned),
    ...expiresOnFields(certificateExpiresOn(values, existing), existing),
    ...extrasFields(values, existing),
  };
  if (existing) return fields;
  const pem = certificatePem(values.certificate);
  if (!pem || !key) return undefined;
  return {
    ...fields,
    kind: 'signing',
    algorithm: key.algorithm,
    private: key.private,
    public: key.public,
    certificate: pem,
    origin: 'imported',
  };
}

type Props = Omit<FormProps<CertificateValues>, 'onSubmit'> & {
  onSubmit: (values: CertificateValues, key?: SshMaterial) => void;
};

export function CertificateForm({ initial, editing, onSubmit, onCancel, pending, error, submitLabel }: Props) {
  const t = useT();
  const { control, handleSubmit, setError, setValue } = useForm<CertificateValues>({
    resolver: zodResolver(editing ? certificateEditSchema : certificateSchema),
    defaultValues: initial,
  });
  const certPem = useWatch({ control, name: 'certificate' });
  // The end date the certificate states (read-only), or, with none readable, the date the item holds.
  const endDate = useMemo(() => certificateEndDate(editing ? certPem : (certificatePem(certPem) ?? '')), [certPem, editing]);
  const expiryLocked = endDate !== null || (editing && initial.expiresOn !== '');
  useEffect(() => {
    if (endDate !== null) setValue('expiresOn', endDate);
    else if (!editing) setValue('expiresOn', '');
  }, [endDate, editing, setValue]);
  const certWarnings = useMemo(() => (certPem.trim() === '' ? [] : warningsForCertificatePem(certPem)), [certPem]);
  return (
    <form
      className="stack form-wide"
      noValidate
      onSubmit={handleSubmit(async (values) => {
        if (editing) return onSubmit(values);
        if (!certificatePem(values.certificate)) {
          setError('certificate', { message: 'keys.certificate.error.pem' });
          return undefined;
        }
        const key = await certificateKey(values.privateKey);
        if (!key) {
          setError('privateKey', { message: 'keys.certificate.error.key' });
          return undefined;
        }
        return onSubmit(values, key);
      })}
    >
      <section className="card pad" aria-labelledby="h-cert">
        <h2 id="h-cert">{t('keys.certificate.details')}</h2>
        <Field control={control} name="name" label={t('newItem.name')} autoFocus placeholder={t('ph.certName')} />
        {editing ? (
          <p className="hint">{t('keys.halvesFixed')}</p>
        ) : (
          <>
            <Field
              control={control}
              name="certificate"
              label={t('keys.certificate.pem')}
              multiline
              mono
              autoComplete="off"
              placeholder="-----BEGIN CERTIFICATE-----"
            />
            <CryptoWarningNotices warnings={certWarnings} />
            <Field
              control={control}
              name="privateKey"
              label={t('keys.certificate.key')}
              hint={t('keys.certificate.keyHint')}
              multiline
              mono
              autoComplete="off"
              placeholder="-----BEGIN PRIVATE KEY-----"
            />
          </>
        )}
      </section>
      <ExtrasSections control={control} kind="certificate" />
      <section className="card pad" aria-labelledby="h-cert-more">
        <h2 id="h-cert-more" className="sr">
          {t('newItem.more')}
        </h2>
        <Field
          control={control}
          name="expiresOn"
          label={t('keys.expiresOn')}
          hint={t(endDate !== null ? 'keys.certificate.expiresOnFromCert' : expiryLocked ? 'keys.certificate.expiresOnFixed' : 'keys.expiresOnHint')}
          type="date"
          readOnly={expiryLocked}
          autoComplete="off"
        />
        <Field control={control} name="note" label={t('item.notes')} multiline placeholder={t('ph.notes')} />
        <CheckField control={control} name="pinned">
          {t('newItem.favorite')}
        </CheckField>
      </section>
      <Actions control={control} pending={pending} onCancel={onCancel} submitLabel={submitLabel} error={error} />
    </form>
  );
}
