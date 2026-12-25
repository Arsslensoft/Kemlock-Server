import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { type MessageId, useT } from '@/i18n';
import { type CodeValues, codeSchema, normaliseCode } from '@/lib/schemas';
import { Button } from './Button';
import { Field } from './fields';
import { Notice } from './Notice';

/** One six-digit code and a button: the second step of sign-in, and TOTP enrolment. */
export function CodeForm({
  label,
  submitLabel,
  onSubmit,
  pending,
  error,
  hint,
  schema = codeSchema,
  text = false,
}: {
  label: string;
  submitLabel: string;
  onSubmit: (code: string) => void;
  pending?: boolean;
  error?: { id: MessageId; values?: Record<string, string | number> } | undefined;
  hint?: string;
  /** What a code must look like, when it isn't six digits. */
  schema?: typeof codeSchema;
  /** The code has letters in it (a recovery code). */
  text?: boolean;
}) {
  const t = useT();
  const { control, handleSubmit } = useForm<CodeValues>({
    resolver: zodResolver(schema),
    defaultValues: { code: '' },
  });
  return (
    <form
      className="stack"
      noValidate
      onSubmit={handleSubmit((values) => onSubmit(normaliseCode(values.code)))}
    >
      <Field
        control={control}
        name="code"
        label={label}
        hint={hint}
        code
        inputMode={text ? 'text' : 'numeric'}
        autoComplete={text ? 'off' : 'one-time-code'}
        autoFocus
        placeholder={t(text ? 'ph.recoveryCode' : 'ph.code')}
      />
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <Button type="submit" variant="primary" size="large" block isDisabled={pending}>
        {submitLabel}
      </Button>
    </form>
  );
}
