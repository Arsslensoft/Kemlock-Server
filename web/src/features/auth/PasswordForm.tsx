import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { type MessageId, useT } from '@/i18n';
import { type PasswordValues, passwordSchema } from '@/lib/schemas';
import { Button } from '@/ui/Button';
import { Field } from '@/ui/fields';
import { Notice } from '@/ui/Notice';

/** The master-password box (plus optional 2SKD Secret Key) and its button. */
export function PasswordForm({
  onSubmit,
  submitLabel,
  pending,
  showSecretKey,
  error,
}: {
  onSubmit: (password: string, secretKey?: string) => void;
  submitLabel: string;
  pending?: boolean;
  showSecretKey?: boolean;
  error?: { id: MessageId; values?: Record<string, string | number> } | undefined;
}) {
  const t = useT();
  const { control, handleSubmit } = useForm<PasswordValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { password: '', secretKey: '' },
  });
  return (
    <form
      className="stack"
      noValidate
      onSubmit={handleSubmit((values) =>
        values.secretKey?.trim()
          ? onSubmit(values.password, values.secretKey)
          : onSubmit(values.password),
      )}
    >
      <Field
        control={control}
        name="password"
        label={t('field.masterPassword')}
        type="password"
        autoComplete="current-password"
        large
        autoFocus={!showSecretKey}
        placeholder={t('ph.masterPassword')}
      />
      {showSecretKey ? (
        <Field
          control={control}
          name="secretKey"
          label={t('password.secretKeyLabel')}
          hint={t('password.secretKeyHint')}
          type="text"
          autoComplete="off"
          large
          autoFocus
          placeholder={t('ph.secretKey')}
        />
      ) : null}
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <Button type="submit" variant="primary" size="large" block isDisabled={pending}>
        {pending ? t('signIn.opening') : submitLabel}
      </Button>
    </form>
  );
}
