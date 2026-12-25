// An SSH key: made in the browser (post-quantum ML-DSA-44 + Ed25519, ML-DSA-87, ML-DSA-65, or
// classical Ed25519, ECDSA P-256 or RSA) or pasted as a PKCS#8 private key.
// An item that exists keeps its halves; only its name, notes and extras change.
import { zodResolver } from '@hookform/resolvers/zod';
import { useEffect, useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { CheckField, Field, RadioCards } from '@/ui/fields';
import { itemNote, noteMembers, pinMembers } from '../members';
import { CryptoWarningNotices } from '../CryptoWarningNotices';
import { type CryptoWarning, displayKeyAlgorithm, warningsForSshKey } from '../keyWarnings';
import { type ItemData, type VaultItem, itemName } from '../vault';
import { ExtrasSections } from './ExtrasSections';
import { expiresOnDefault, expiresOnFields, expiresOnShape } from './keyExpiry';
import { extrasDefaults, extrasFields, extrasShape } from './extras';
import {
  type GeneratableSshAlgorithm,
  type SshMaterial,
  generateSshKey,
  readPastedSshKey,
  sshChoiceAlgorithm,
} from './keyMaterial';
import { Actions, type FormProps, isPinned } from './parts';

const text = (max: number) => z.string().max(max, 'error.tooLong');
const sshAlgSchema = z.enum(['mldsa44-ed25519', 'ml-dsa-87', 'ml-dsa-65', 'ed25519', 'ecdsa-p256', 'rsa-3072', 'rsa-4096']);

const base = {
  name: z.string().trim().min(1, 'error.required').max(200, 'error.tooLong'),
  note: text(10000),
  pinned: z.boolean(),
  genAlgorithm: sshAlgSchema,
  pasted: text(50000),
  generatedPrivate: z.string(),
  generatedPublic: z.string(),
  ...expiresOnShape,
  ...extrasShape,
};

export const sshKeySchema = z.object(base).refine((v) => v.generatedPrivate !== '' || v.pasted.trim() !== '', {
  path: ['pasted'],
  message: 'error.required',
});
export const sshKeyEditSchema = z.object(base);
export type SshKeyValues = z.infer<typeof sshKeySchema>;

export function sshKeyDefaults(item?: VaultItem): SshKeyValues {
  return {
    name: item ? itemName(item) : '',
    note: itemNote('ssh-key', item?.data),
    pinned: isPinned(item),
    genAlgorithm: 'mldsa44-ed25519',
    pasted: '',
    generatedPrivate: '',
    generatedPublic: '',
    expiresOn: expiresOnDefault(item),
    ...extrasDefaults(item),
  };
}

/** The fields an SSH key form owns. A key that exists changes only its name, notes and extras. */
export function sshKeyFields(values: SshKeyValues, existing: VaultItem | undefined, material?: SshMaterial): ItemData {
  const fields: ItemData = {
    name: values.name,
    ...noteMembers('ssh-key', values.note),
    ...pinMembers('ssh-key', values.pinned),
    ...expiresOnFields(values.expiresOn, existing),
    ...extrasFields(values, existing),
  };
  if (!material) return fields;
  return {
    ...fields,
    kind: 'ssh',
    algorithm: material.algorithm,
    ...(material.bits !== undefined ? { bits: material.bits } : {}),
    private: material.private,
    public: material.public,
    origin: values.generatedPrivate !== '' ? 'generated' : 'imported',
  };
}

type Props = Omit<FormProps<SshKeyValues>, 'onSubmit'> & {
  onSubmit: (values: SshKeyValues, material?: SshMaterial) => void;
};

export function SshKeyForm({ initial, editing, onSubmit, onCancel, pending, error, submitLabel }: Props) {
  const t = useT();
  const { control, handleSubmit, setValue, setError } = useForm<SshKeyValues>({
    resolver: zodResolver(editing ? sshKeyEditSchema : sshKeySchema),
    defaultValues: initial,
  });
  const [busy, setBusy] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const genAlgorithm = useWatch({ control, name: 'genAlgorithm' }) as GeneratableSshAlgorithm;
  const pasted = useWatch({ control, name: 'pasted' });
  const generated = useWatch({ control, name: 'generatedPrivate' }) !== '';
  const [material, setMaterial] = useState<SshMaterial>();
  const [pastedWarnings, setPastedWarnings] = useState<CryptoWarning[]>([]);

  useEffect(() => {
    let live = true;
    if (generated || pasted.trim() === '') {
      setPastedWarnings([]);
      return undefined;
    }
    void readPastedSshKey(pasted).then((read) => {
      if (!live) return;
      setPastedWarnings(read ? warningsForSshKey(read.algorithm, read.bits) : []);
    });
    return () => {
      live = false;
    };
  }, [generated, pasted]);

  async function generate() {
    setBusy(true);
    setUnsupported(false);
    try {
      const made = await generateSshKey(genAlgorithm);
      setMaterial(made);
      setValue('generatedPrivate', made.private);
      setValue('generatedPublic', made.public);
      setValue('pasted', '');
    } catch {
      setUnsupported(true);
    } finally {
      setBusy(false);
    }
  }

  async function submit(values: SshKeyValues) {
    if (editing) return onSubmit(values);
    if (material && values.generatedPrivate !== '') return onSubmit(values, material);
    const read = await readPastedSshKey(values.pasted);
    if (!read) {
      setError('pasted', { message: 'keys.ssh.error.paste' });
      return undefined;
    }
    return onSubmit(values, read);
  }

  // What the chosen radio card will make, or what was made: `rsa-4096` reads as RSA with 4096 bits.
  const chosen = sshChoiceAlgorithm(genAlgorithm);
  const shown = material ?? chosen;
  const activeWarnings = generated
    ? warningsForSshKey(shown.algorithm, shown.bits)
    : pasted.trim() !== ''
      ? pastedWarnings
      : warningsForSshKey(chosen.algorithm, chosen.bits);

  return (
    <form className="stack form-wide" noValidate onSubmit={handleSubmit(submit)}>
      <section className="card pad" aria-labelledby="h-ssh">
        <h2 id="h-ssh">{t('keys.ssh.details')}</h2>
        <Field control={control} name="name" label={t('newItem.name')} autoFocus placeholder={t('ph.sshName')} />
        {editing ? (
          <p className="hint">{t('keys.halvesFixed')}</p>
        ) : (
          <>
            <RadioCards
              control={control}
              name="genAlgorithm"
              legend={t('keys.ssh.algorithm')}
              options={[
                {
                  value: 'mldsa44-ed25519',
                  title: t('keys.ssh.alg.mldsa44Ed25519'),
                  hint: t('keys.ssh.alg.mldsa44Ed25519Hint'),
                },
                {
                  value: 'ml-dsa-87',
                  title: t('keys.ssh.alg.mlDsa87'),
                  hint: t('keys.ssh.alg.mlDsa87Hint'),
                },
                {
                  value: 'ml-dsa-65',
                  title: t('keys.ssh.alg.mlDsa65'),
                  hint: t('keys.ssh.alg.mlDsa65Hint'),
                },
                {
                  value: 'ed25519',
                  title: t('keys.ssh.alg.ed25519'),
                  hint: t('keys.ssh.alg.ed25519Hint'),
                },
                {
                  value: 'ecdsa-p256',
                  title: t('keys.ssh.alg.ecdsaP256'),
                  hint: t('keys.ssh.alg.ecdsaP256Hint'),
                },
                {
                  value: 'rsa-3072',
                  title: t('keys.ssh.alg.rsa3072'),
                  hint: t('keys.ssh.alg.rsa3072Hint'),
                },
                {
                  value: 'rsa-4096',
                  title: t('keys.ssh.alg.rsa4096'),
                  hint: t('keys.ssh.alg.rsa4096Hint'),
                },
              ]}
            />
            <CryptoWarningNotices warnings={activeWarnings} />
            <div className="gen-row">
              <Button onPress={() => void generate()} isDisabled={busy}>
                {t('keys.ssh.generate')}
              </Button>
              <span className="hint">{t('itemForm.ssh.orPaste')}</span>
            </div>
            {generated ? (
              <p className="hint">
                {t('keys.ssh.generatedNamed', { algorithm: displayKeyAlgorithm(shown.algorithm, shown.bits) })}
              </p>
            ) : null}
            {unsupported ? <p className="error">{t('keys.ssh.error.unsupported')}</p> : null}
            {generated ? null : (
              <Field
                control={control}
                name="pasted"
                label={t('keys.ssh.paste')}
                hint={t('keys.ssh.pasteHint')}
                multiline
                mono
                autoComplete="off"
                placeholder="-----BEGIN PRIVATE KEY-----"
              />
            )}
          </>
        )}
      </section>
      <ExtrasSections control={control} kind="ssh-key" />
      <section className="card pad" aria-labelledby="h-ssh-more">
        <h2 id="h-ssh-more" className="sr">
          {t('newItem.more')}
        </h2>
        <Field
          control={control}
          name="expiresOn"
          label={t('keys.expiresOn')}
          hint={t('keys.expiresOnHint')}
          type="date"
          autoComplete="off"
        />
        <Field control={control} name="note" label={t('item.notes')} multiline placeholder={t('ph.notes')} />
        <CheckField control={control} name="pinned">
          {t('newItem.favorite')}
        </CheckField>
      </section>
      <Actions control={control} pending={pending || busy} onCancel={onCancel} submitLabel={submitLabel} error={error} />
    </form>
  );
}
