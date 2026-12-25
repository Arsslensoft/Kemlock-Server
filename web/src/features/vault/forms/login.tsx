// The login form: name, username and password with a compact generator under it, a list of
// websites each with its match rule, linked items, custom fields, notes and the favorite box.
import { zodResolver } from '@hookform/resolvers/zod';
import { useState } from 'react';
import { type Control, useController, useForm, useWatch } from 'react-hook-form';
import type { z } from 'zod';
import { type MessageId, useT } from '@/i18n';
import { DEFAULT_GENERATOR, type GeneratorOptions, generatePassword } from '@/lib/password';
import { useStrength } from '@/lib/useStrength';
import { loginSchema } from '@/lib/schemas';
import { Button } from '@/ui/Button';
import { CheckField, Field } from '@/ui/fields';
import { clearPasswordIgnoreFields } from '@/features/reports/healthIgnore';
import { itemNote, noteMembers, pinMembers, previousPasswordFields } from '../members';
import { type ItemData, type VaultItem, itemName, loginOf } from '../vault';
import { ExtrasSections } from './ExtrasSections';
import { GeneratorPanel } from './GeneratorPanel';
import { useFormEnv } from './env';
import { WebsitesEditor } from './WebsitesEditor';
import { extrasDefaults, extrasFields, extrasShape } from './extras';
import { Actions, type FormProps, isPinned } from './parts';
import { siteRowsOf, sitesFields, sitesSchema } from './siteRows';

export const loginFormSchema = loginSchema.omit({ url: true }).extend({ websites: sitesSchema, ...extrasShape });
export type LoginFormValues = z.infer<typeof loginFormSchema>;

export function loginDefaults(item?: VaultItem): LoginFormValues {
  const login = item ? loginOf(item) : undefined;
  return {
    name: item ? itemName(item) : '',
    username: login?.username ?? '',
    password: login?.password ?? '',
    websites: siteRowsOf(item?.data),
    notes: itemNote('login', item?.data),
    favorite: isPinned(item),
    ...extrasDefaults(item),
  };
}

/**
 * The fields a login form owns. The websites are written the way `websites.ts` describes, a
 * replaced password joins `previousPasswords`, and what other apps wrote (passkeys, tags) stays
 * because `saveItem` merges over it.
 */
export function loginFields(values: LoginFormValues, existing?: VaultItem): ItemData {
  // A new password is dated, and the dismissals that were about the old one go (docs/security-reports.md, section 6).
  const before = existing ? loginOf(existing).password : '';
  const changed = values.password !== before;
  return {
    name: values.name,
    username: values.username,
    password: values.password,
    ...(changed && values.password !== '' ? { passwordChangedAt: Date.now() } : {}),
    // A new login is dated, as the app's model does: the compromised-site report reads it.
    ...(existing ? {} : { addedAt: Date.now() }),
    ...(changed ? clearPasswordIgnoreFields(existing?.data) : {}),
    ...previousPasswordFields(existing?.data, before, values.password, Date.now()),
    ...sitesFields(values.websites, existing?.data),
    ...noteMembers('login', values.notes),
    ...pinMembers('login', values.favorite),
    ...extrasFields(values, existing),
  };
}

function Websites({ control }: { control: Control<LoginFormValues> }) {
  const { field, fieldState } = useController({ control, name: 'websites' });
  return <WebsitesEditor value={field.value} onChange={field.onChange} showProblems={Boolean(fieldState.error)} />;
}

export function LoginForm({ initial, onSubmit, onCancel, pending, error, submitLabel }: FormProps<LoginFormValues>) {
  const t = useT();
  const { hideSecrets } = useFormEnv();
  const { control, handleSubmit, setValue } = useForm<LoginFormValues>({
    resolver: zodResolver(loginFormSchema),
    defaultValues: initial,
  });
  const [generator, setGenerator] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const password = useWatch({ control, name: 'password' });
  const name = useWatch({ control, name: 'name' });
  const username = useWatch({ control, name: 'username' });
  // What the weak-password report uses: the item's own name and username make a password easier to guess.
  const strength = useStrength(password, [name, username, username.split('@')[0] ?? ''].filter((text) => text !== ''));
  return (
    <form className="stack form-wide" noValidate onSubmit={handleSubmit(onSubmit)}>
      <section className="card pad" aria-labelledby="h-main">
        <h2 id="h-main" className="sr">
          {t('newItem.login.details')}
        </h2>
        <Field control={control} name="name" label={t('newItem.name')} autoFocus placeholder={t('ph.loginName')} />
        <div className="pair">
          <Field control={control} name="username" label={t('item.username')} autoComplete="off" placeholder={t('ph.username')} />
          {hideSecrets ? (
            <div className="field">
              <span className="label">{t('item.password')}</span>
              <p className="hint">{t('item.passwordHidden.edit')}</p>
            </div>
          ) : (
            <Field
              control={control}
              name="password"
              label={t('item.password')}
              type="password"
              mono
              autoComplete="new-password"
              hint={password ? t(`newItem.strength.${strength}` as MessageId, { length: password.length }) : undefined}
              action={
                <Button
                  onPress={() =>
                    setValue('password', generatePassword(generator), { shouldDirty: true, shouldValidate: true })
                  }
                >
                  {t('newItem.generate')}
                </Button>
              }
              placeholder={t('ph.password')}
            />
          )}
        </div>
        {hideSecrets ? null : <GeneratorPanel options={generator} onChange={setGenerator} />}
        <Websites control={control} />
      </section>
      <ExtrasSections control={control} kind="login" />
      <section className="card pad" aria-labelledby="h-more">
        <h2 id="h-more" className="sr">
          {t('newItem.more')}
        </h2>
        <Field control={control} name="notes" label={t('item.notes')} multiline placeholder={t('ph.notes')} />
        <CheckField control={control} name="favorite">
          {t('newItem.favorite')}
        </CheckField>
      </section>
      <Actions control={control} pending={pending} onCancel={onCancel} submitLabel={submitLabel} error={error} />
    </form>
  );
}
