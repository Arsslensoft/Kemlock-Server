// A PGP key: generated in the browser as a post-quantum RFC 9580 key (Category 5 ML-DSA-87+Ed448 /
// ML-KEM-1024+X448 by default, or Category 3 ML-DSA-65+Ed25519 / ML-KEM-768+X25519), as GnuPG 2.5's
// Ed25519 + Kyber-768, or as a classical Ed25519 or RSA 4096 key for tools that read nothing newer;
// or pasted as ASCII armor. An item that exists changes only its name, notes and extras.
import { zodResolver } from '@hookform/resolvers/zod';
import { useMemo, useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { CheckField, Field, RadioCards } from '@/ui/fields';
import { itemNote, noteMembers, pinMembers } from '../members';
import { CryptoWarningNotices } from '../CryptoWarningNotices';
import { warningsForPgpBase64, warningsForPgpKeyType } from '../keyWarnings';
import { type ItemData, type VaultItem, itemName } from '../vault';
import { ExtrasSections } from './ExtrasSections';
import { extrasDefaults, extrasFields, extrasShape } from './extras';
import { pgpHalves, pgpSecretProtected } from './keyMaterial';
import { Actions, type FormProps, isPinned } from './parts';
import type { WebPgpKeyType } from './pqCrypto';

const pgpTypeSchema = z.enum(['pqCat5', 'pqStandard', 'pqGnupg', 'ed25519', 'rsa4096']);

/** What a generated key is called in the hint after it is made; algorithm names are not translated. */
const PGP_TYPE_NAMES: Record<WebPgpKeyType, string> = {
  pqCat5: 'ready for quantum computers (ML-DSA-87 + Ed448)',
  pqStandard: 'ready for quantum computers (ML-DSA-65 + Ed25519)',
  pqGnupg: 'Ed25519 + Kyber-768',
  ed25519: 'Ed25519',
  rsa4096: 'RSA 4096',
};

const base = {
  name: z.string().trim().min(1, 'error.required').max(200, 'error.tooLong'),
  email: z.string().trim().max(200, 'error.tooLong'),
  pgpType: pgpTypeSchema,
  note: z.string().max(10000, 'error.tooLong'),
  pinned: z.boolean(),
  armor: z.string().max(200000, 'error.tooLong'),
  generatedPrivate: z.string(),
  generatedPublic: z.string(),
  ...extrasShape,
};

export const pgpKeySchema = z
  .object(base)
  .refine((v) => v.generatedPrivate !== '' || v.armor.trim() !== '', {
    path: ['armor'],
    message: 'error.required',
  });
export const pgpKeyEditSchema = z.object(base);
export type PgpKeyValues = z.infer<typeof pgpKeySchema>;

export function pgpKeyDefaults(item?: VaultItem): PgpKeyValues {
  return {
    name: item ? itemName(item) : '',
    email: '',
    pgpType: 'pqCat5',
    note: itemNote('pgp-key', item?.data),
    pinned: isPinned(item),
    armor: '',
    generatedPrivate: '',
    generatedPublic: '',
    ...extrasDefaults(item),
  };
}

/**
 * The fields a PGP key form owns; undefined when the pasted armor is not an OpenPGP key. `existing`
 * is the item being edited, whose key stays as it was.
 */
export function pgpKeyFields(values: PgpKeyValues, existing?: VaultItem): ItemData | undefined {
  const fields: ItemData = {
    name: values.name,
    ...noteMembers('pgp-key', values.note),
    ...pinMembers('pgp-key', values.pinned),
    ...extrasFields(values, existing),
  };
  if (existing) return fields;
  if (values.generatedPrivate !== '') {
    return {
      ...fields,
      kind: 'pgp',
      algorithm: 'pgp',
      private: values.generatedPrivate,
      public: values.generatedPublic || undefined,
      origin: 'generated',
    };
  }
  const halves = pgpHalves(values.armor);
  // A private half is what makes it a key of the vault; a public-only paste belongs to Contacts.
  if (!halves?.private) return undefined;
  return {
    ...fields,
    kind: 'pgp',
    algorithm: 'pgp',
    private: halves.private,
    public: halves.public,
    // A passphrase on the private half: its S2K usage octet is not zero.
    protected: pgpSecretProtected(halves.private) ? true : undefined,
    origin: 'imported',
  };
}

export function PgpKeyForm({ initial, editing, onSubmit, onCancel, pending, error, submitLabel }: FormProps<PgpKeyValues>) {
  const t = useT();
  const { control, getValues, handleSubmit, setValue, setError, clearErrors } = useForm<PgpKeyValues>({
    resolver: zodResolver(editing ? pgpKeyEditSchema : pgpKeySchema),
    defaultValues: initial,
  });
  const [busy, setBusy] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const armor = useWatch({ control, name: 'armor' });
  const pgpType = useWatch({ control, name: 'pgpType' }) as WebPgpKeyType;
  const generatedPrivate = useWatch({ control, name: 'generatedPrivate' });
  const generated = generatedPrivate !== '';
  // The type the key in hand was made as: the radio cards may move on after it.
  const [madeAs, setMadeAs] = useState<WebPgpKeyType>('pqCat5');

  const pastedWarnings = useMemo(() => {
    if (generated || armor.trim() === '') return [];
    const halves = pgpHalves(armor);
    return halves?.private ? warningsForPgpBase64(halves.private) : [];
  }, [armor, generated]);

  // What the chosen card will make, or what was made; nothing while a pasted key is what counts.
  const typeWarnings = generated ? warningsForPgpBase64(generatedPrivate) : armor.trim() === '' ? warningsForPgpKeyType(pgpType) : [];

  async function generate() {
    const values = getValues();
    const userName = values.name.trim();
    const email = values.email.trim();
    if (!userName) {
      setError('name', { message: 'error.required' });
      return;
    }
    if (!email || !z.email().safeParse(email).success) {
      setError('email', { message: 'error.email' });
      return;
    }
    clearErrors(['name', 'email', 'armor']);
    setBusy(true);
    setUnsupported(false);
    try {
      const { generatePqPgpKey } = await import('./pqCrypto');
      const made = await generatePqPgpKey({ name: userName, email, type: pgpType, expiresInYears: 2 });
      setMadeAs(pgpType);
      setValue('generatedPrivate', made.private);
      setValue('generatedPublic', made.public);
      setValue('armor', '');
    } catch {
      setUnsupported(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="stack form-wide"
      noValidate
      onSubmit={handleSubmit((values) => {
        if (!editing && !pgpKeyFields(values)) {
          setError('armor', { message: 'keys.pgp.error.armor' });
          return;
        }
        onSubmit(values);
      })}
    >
      <section className="card pad" aria-labelledby="h-pgp">
        <h2 id="h-pgp">{t('keys.pgp.details')}</h2>
        <Field control={control} name="name" label={t('newItem.name')} autoFocus placeholder={t('ph.pgpName')} />
        {editing ? (
          <p className="hint">{t('keys.halvesFixed')}</p>
        ) : (
          <>
            <Field control={control} name="email" label={t('keys.pgp.email')} type="email" placeholder="ada@example.org" />
            <RadioCards
              control={control}
              name="pgpType"
              legend={t('keys.ssh.algorithm')}
              options={[
                {
                  value: 'pqCat5',
                  title: t('keys.pgp.alg.pqCat5'),
                  hint: t('keys.pgp.alg.pqCat5Hint'),
                },
                {
                  value: 'pqStandard',
                  title: t('keys.pgp.alg.pqStandard'),
                  hint: t('keys.pgp.alg.pqStandardHint'),
                },
                {
                  value: 'pqGnupg',
                  title: t('keys.pgp.alg.pqGnupg'),
                  hint: t('keys.pgp.alg.pqGnupgHint'),
                },
                {
                  value: 'ed25519',
                  title: t('keys.pgp.alg.ed25519'),
                  hint: t('keys.pgp.alg.ed25519Hint'),
                },
                {
                  value: 'rsa4096',
                  title: t('keys.pgp.alg.rsa4096'),
                  hint: t('keys.pgp.alg.rsa4096Hint'),
                },
              ]}
            />
            <CryptoWarningNotices warnings={typeWarnings} />
            <div className="gen-row">
              <Button onPress={() => void generate()} isDisabled={busy}>
                {t('keys.pgp.generate')}
              </Button>
              <span className="hint">{t('itemForm.ssh.orPaste')}</span>
            </div>
            {generated ? <p className="hint">{t('keys.pgp.generatedNamed', { type: PGP_TYPE_NAMES[madeAs] })}</p> : null}
            {unsupported ? <p className="error">{t('keys.ssh.error.unsupported')}</p> : null}
            {generated ? null : (
              <>
                <Field
                  control={control}
                  name="armor"
                  label={t('keys.pgp.armor')}
                  hint={t('keys.pgp.armorHint')}
                  multiline
                  mono
                  autoComplete="off"
                  placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----"
                />
                <CryptoWarningNotices warnings={pastedWarnings} />
              </>
            )}
          </>
        )}
      </section>
      <ExtrasSections control={control} kind="pgp-key" />
      <section className="card pad" aria-labelledby="h-pgp-more">
        <h2 id="h-pgp-more" className="sr">
          {t('newItem.more')}
        </h2>
        <Field control={control} name="note" label={t('item.notes')} multiline placeholder={t('ph.notes')} />
        <CheckField control={control} name="pinned">
          {t('newItem.favorite')}
        </CheckField>
      </section>
      <Actions control={control} pending={pending || busy} onCancel={onCancel} submitLabel={submitLabel} error={error} />
    </form>
  );
}
