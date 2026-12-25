// Controls and frames the admin screens share. Plain controlled inputs (the screens keep their
// forms in state and check them with Zod before saving), styled by the same classes as src/ui/fields.
import { isApiError } from '@/api/errors';
import { type ChangeEvent, type ReactNode, useId } from 'react';
import { Checkbox, Radio, RadioGroup, Switch } from 'react-aria-components';
import '@/styles/admin.css';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { PasswordInput } from '@/ui/PasswordInput';

export function PageHead({
  title,
  lede,
  actions,
}: {
  title: string;
  lede?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        <h1 className="page-title">{title}</h1>
        {lede ? <p className="lede">{lede}</p> : null}
      </div>
      {actions ? <div className="actions">{actions}</div> : null}
    </div>
  );
}

export function Loading() {
  const t = useT();
  return (
    <p className="empty" role="status">
      {t('state.loading')}
    </p>
  );
}

/** What the server says in `detail` when it refuses a change as things stand (`wrong-state`). */
const REFUSALS: [string, MessageId][] = [
  ['your own', 'admin.refused.ownAccount'],
  ['the last admin', 'admin.refused.lastAdmin'],
  ['only owner of a space', 'admin.refused.soleOwner'],
  ['an account with that email exists', 'admin.refused.accountExists'],
  ['already invited', 'admin.refused.invited'],
  ['already accepted', 'admin.refused.accepted'],
];

/** A failed call, worded by `describeError`, or by the server's own reason for a refusal. */
export function ErrorNotice({ error }: { error: unknown }) {
  const t = useT();
  // Backing out of the re-authentication dialog is not a failure to report.
  if (error instanceof Error && error.name === 'ReauthCancelled') return null;
  const refusal = isApiError(error, 'wrong-state') ? REFUSALS.find(([words]) => error.detail?.includes(words)) : undefined;
  const described = isApiError(error, 'push-relay-no-address')
    ? { id: 'admin.settings.relayNoAddress' as const, values: undefined }
    : refusal
      ? { id: refusal[1], values: undefined }
      : describeError(error);
  return (
    <Notice tone="error" live>
      <p>{t(described.id, described.values)}</p>
    </Notice>
  );
}

/** A page whose data didn't come: its title stays, with what went wrong and a way to ask again. */
export function LoadFailed({
  title,
  error,
  retrying,
  onRetry,
}: {
  title: MessageId;
  error: unknown;
  retrying?: boolean | undefined;
  onRetry: () => void;
}) {
  const t = useT();
  return (
    <>
      <PageHead title={t(title)} />
      <ErrorNotice error={error} />
      <div>
        <Button isDisabled={retrying} onPress={onRetry}>
          {t('action.retry')}
        </Button>
      </div>
    </>
  );
}

export function TextBox({
  label,
  value,
  onChange,
  type = 'text',
  mono,
  hint,
  placeholder,
  error,
  errorValues,
  autoComplete,
  disabled,
  readOnly,
  inputMode,
  required,
  min,
  max,
  step,
  pattern,
  maxLength,
  suffix,
}: {
  label: string;
  value: string;
  onChange?: (value: string) => void;
  type?: 'text' | 'email' | 'password' | 'url' | 'number' | 'search';
  mono?: boolean;
  hint?: ReactNode;
  placeholder?: string;
  error?: MessageId | undefined;
  /** The values the error's words take, such as a range. */
  errorValues?: Record<string, string | number>;
  autoComplete?: string;
  disabled?: boolean;
  readOnly?: boolean;
  inputMode?: 'text' | 'numeric' | 'email' | 'url';
  required?: boolean;
  min?: number;
  max?: number;
  step?: number;
  pattern?: string;
  maxLength?: number;
  /** A unit shown beside the input, such as KiB. */
  suffix?: string;
}) {
  const t = useT();
  const id = useId();
  const described = [hint ? `${id}-h` : '', error ? `${id}-e` : ''].filter((x) => x !== '').join(' ');
  const input = {
    id,
    className: mono ? 'mono' : undefined,
    value,
    placeholder,
    autoComplete: autoComplete ?? 'off',
    spellCheck: false,
    disabled,
    readOnly: readOnly ?? onChange === undefined,
    inputMode,
    required,
    min,
    max,
    step,
    pattern,
    maxLength,
    'aria-invalid': error ? true : undefined,
    'aria-describedby': described || undefined,
    onChange: (event: ChangeEvent<HTMLInputElement>) => onChange?.(event.target.value),
  };
  return (
    <div className="field" data-invalid={error ? true : undefined}>
      <label htmlFor={id}>{label}</label>
      <div className={suffix ? 'with-suffix' : 'contents'}>
        {type === 'password' ? <PasswordInput {...input} /> : <input type={type} {...input} />}
        {suffix ? <span className="unit">{suffix}</span> : null}
      </div>
      {/* Under the input, as in every other field, so inputs side by side stay level. */}
      {hint ? (
        <span className="hint" id={`${id}-h`}>
          {hint}
        </span>
      ) : null}
      {error ? (
        <span className="field-error" id={`${id}-e`}>
          {t(error, errorValues)}
        </span>
      ) : null}
    </div>
  );
}

export function SelectBox({
  label,
  value,
  onChange,
  options,
  hint,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
  hint?: ReactNode;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        value={value}
        disabled={disabled}
        aria-describedby={hint ? `${id}-h` : undefined}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      {hint ? (
        <span className="hint" id={`${id}-h`}>
          {hint}
        </span>
      ) : null}
    </div>
  );
}

export function Toggle({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  hint?: ReactNode;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
}) {
  const hintId = useId();
  return (
    <Switch
      className="switch"
      isSelected={checked}
      onChange={onChange}
      isDisabled={disabled}
      // The name is the label alone; the hint is the description.
      aria-label={label}
      aria-describedby={hint ? hintId : undefined}
    >
      <span className="text">
        <span className="t">{label}</span>
        {hint ? (
          <span className="hint" id={hintId}>
            {hint}
          </span>
        ) : null}
      </span>
      <span className="track" />
    </Switch>
  );
}

export function CheckBox({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: ReactNode;
  hint?: ReactNode;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
}) {
  const labelId = useId();
  const hintId = useId();
  return (
    <Checkbox
      className="check"
      isSelected={checked}
      onChange={onChange}
      isDisabled={disabled}
      // The name is the label alone; the hint is the description.
      aria-labelledby={labelId}
      aria-describedby={hint ? hintId : undefined}
    >
      <span className="box">
        <Icon name="check" />
      </span>
      <span>
        <span className="t" id={labelId}>
          {label}
        </span>
        {hint ? (
          <span className="hint" id={hintId}>
            {hint}
          </span>
        ) : null}
      </span>
    </Checkbox>
  );
}

export interface Choice {
  value: string;
  title: ReactNode;
  hint?: ReactNode;
  disabled?: boolean;
}

export function ChoiceGroup({
  legend,
  value,
  onChange,
  options,
}: {
  legend: string;
  value: string;
  onChange: (value: string) => void;
  options: Choice[];
}) {
  return (
    <RadioGroup aria-label={legend} value={value} onChange={onChange} className="opts">
      {options.map((option) => (
        <Radio key={option.value} value={option.value} isDisabled={option.disabled} className="opt">
          <span className="box">
            <Icon name="check" />
          </span>
          <span>
            <span className="t">{option.title}</span>
            {option.hint ? <span className="hint">{option.hint}</span> : null}
          </span>
        </Radio>
      ))}
    </RadioGroup>
  );
}

/** A switch on its own row inside a card. */
export function SwitchRow(props: Parameters<typeof Toggle>[0]) {
  return (
    <div className="adm-switchrow">
      <Toggle {...props} />
    </div>
  );
}

/** A `<dt>`/`<dd>` row of the security cards. */
export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  );
}
