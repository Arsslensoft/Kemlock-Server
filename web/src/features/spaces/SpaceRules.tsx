// A space's rules: the policy set of its chain. Owners and Admins set them, saved together as one
// `policies` record; other members read the ones that are on. Only rules that a server or a client
// enforces are offered, and each says what really follows it. A rule with no control here (account
// recovery among them) stays as it is.
import { type FormEvent, useId, useState } from 'react';
import { Switch } from 'react-aria-components';
import { IntlProvider, useIntl } from 'react-intl';
import type { MemberViewDto } from '@/api/spaces';
import type { ChainPolicies, ChainPoliciesChange } from '@/crypto/types';
import { useT } from '@/i18n';
// These words are this page's alone, so the sign-in page doesn't carry them.
import words from '@/i18n/en.rules.json';
import '@/styles/account.css';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import type { Described } from '../account/errors';
import type { SpaceDetail } from './model';
import { type Done, succeeded } from './outcome';

const SWITCHES = [
  'requireSso',
  'twoStep',
  'singleSpace',
  'disableSend',
  'alwaysShowEmail',
  'disableExport',
  'noPasskeyUse',
] as const;

/** The phone app asks for 12 characters of everyone, so a space can only ask for more. */
const LENGTHS = [14, 16, 20];
/** The web vault closes after 15 idle minutes whatever a space says, so only a shorter time does anything. */
const MINUTES = [1, 2, 5, 10];
/** The most people the single sign-on dialog names in each of its lists. */
const NAMED = 20;

export interface SpaceRulesProps {
  detail: SpaceDetail;
  busy: boolean;
  /** Why the page's last change failed, shown here too when it was this form's. */
  error?: Described | undefined;
  onSave: (change: ChainPoliciesChange) => Done;
  /** Whether the server offers single sign-on to this email. */
  offersSso: (email: string) => Promise<boolean>;
}

export function SpaceRules(props: SpaceRulesProps) {
  const intl = useIntl();
  const trust = props.detail.trust;
  const me = props.detail.view.me;
  // The rules are the chain's: an unchecked chain gives none, and only members are told them.
  if (trust?.kind !== 'verified' || me.state !== 'confirmed') return null;
  const rules = trust.view.policies;
  return (
    <IntlProvider
      locale={intl.locale}
      defaultLocale="en"
      messages={{ ...(intl.messages as Record<string, string>), ...words }}
    >
      {me.role === 'owner' || me.role === 'admin' ? <RulesForm {...props} rules={rules} /> : <RulesOn rules={rules} />}
    </IntlProvider>
  );
}

/** A rule as a line of text: its name, what it does, and its setting when it has one. */
function RuleRow({ name, hint, values = [] }: { name: string; hint: string; values?: string[] }) {
  return (
    <li className="row">
      <div className="grow">
        <div>{name}</div>
        <div className="hint">{hint}</div>
      </div>
      {values.map((value) => (
        <span className="tag" key={value}>
          {value}
        </span>
      ))}
    </li>
  );
}

function AccountRecovery() {
  const t = useT();
  return <RuleRow name={t('space.rules.accountRecovery')} hint={t('space.rules.accountRecovery.hint')} />;
}

/** What a member who can't change the rules is shown: the ones that are on. */
function RulesOn({ rules }: { rules: ChainPolicies }) {
  const t = useT();
  const on = SWITCHES.filter((rule) => rules[rule]);
  const length = rules.masterPassword.minLength;
  const { minutes, action } = rules.sessionTimeout;
  const none = on.length === 0 && length === 0 && minutes === 0 && !rules.accountRecovery;
  return (
    <section className="card" aria-labelledby="h-rules">
      <div className="card-head">
        <h2 id="h-rules">{t('space.rules.title')}</h2>
      </div>
      {none ? (
        <p className="empty">{t('space.rules.none')}</p>
      ) : (
        <>
          <p className="hint">{t('space.rules.readOnly')}</p>
          <ul className="plain">
            {on.map((rule) => (
              <RuleRow key={rule} name={t(`space.rules.${rule}`)} hint={t(`space.rules.${rule}.hint`)} />
            ))}
            {length > 0 ? (
              <RuleRow
                name={t('space.rules.minLength')}
                hint={t('space.rules.minLength.hint')}
                values={[t('space.rules.minLength.value', { count: length })]}
              />
            ) : null}
            {minutes > 0 ? (
              <RuleRow
                name={t('space.rules.timeout')}
                hint={t('space.rules.timeout.hint')}
                values={[
                  t('space.rules.timeout.value', { count: minutes }),
                  t(action === 'log-out' ? 'space.rules.timeoutAction.logOut' : 'space.rules.timeoutAction.lock'),
                ]}
              />
            ) : null}
            {rules.accountRecovery ? <AccountRecovery /> : null}
          </ul>
        </>
      )}
    </section>
  );
}

/** A rule that is on or off: the switch is named by the rule, and what it does describes it. */
function Toggle({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  hint: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled: boolean;
}) {
  const hintId = useId();
  return (
    <Switch
      className="switch"
      isSelected={checked}
      onChange={onChange}
      isDisabled={disabled}
      aria-label={label}
      aria-describedby={hintId}
    >
      <span className="text">
        <span className="t">{label}</span>
        <span className="hint" id={hintId}>
          {hint}
        </span>
      </span>
      <span className="track" />
    </Switch>
  );
}

function Choice({
  label,
  hint,
  value,
  onChange,
  options,
  disabled,
}: {
  label: string;
  hint?: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
  disabled: boolean;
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

/** Who requiring single sign-on would bind: those it moves to it, and those the server offers it to no more. */
interface Reach {
  lockedOut: MemberViewDto[];
  stranded: MemberViewDto[];
}

const domainOf = (email: string) => email.slice(email.lastIndexOf('@') + 1).toLowerCase();

/**
 * Whether the server offers single sign-on to anyone here, and who it would bind. It is asked once
 * for each email domain, which is all its answer depends on. Null when it offers it to none.
 */
async function ssoReach(detail: SpaceDetail, offersSso: (email: string) => Promise<boolean>): Promise<Reach | null> {
  // Owners and admins are exempt.
  const bound = detail.members.filter(
    (m) => (m.role === 'member' || m.role === 'custom') && m.state !== 'revoked' && !m.erased,
  );
  const own = detail.members.find((m) => m.user === detail.view.me.user);
  const emails = new Map<string, string>();
  for (const member of [own, ...bound]) {
    if (member?.email) emails.set(domainOf(member.email), member.email);
  }
  if (emails.size === 0) throw new Error('no email to ask about');
  const offered = new Set<string>();
  for (const [domain, email] of emails) {
    if (await offersSso(email)) offered.add(domain);
  }
  if (offered.size === 0) return null;
  const stranded = bound.filter((m) => m.email && !offered.has(domainOf(m.email)));
  return { lockedOut: bound.filter((m) => !stranded.includes(m)), stranded };
}

function Names({ members }: { members: MemberViewDto[] }) {
  const t = useT();
  return (
    <ul>
      {members.slice(0, NAMED).map((m) => (
        <li key={m.user}>{m.name || m.email || m.user.slice(0, 8)}</li>
      ))}
      {members.length > NAMED ? <li>{t('space.rules.sso.more', { count: members.length - NAMED })}</li> : null}
    </ul>
  );
}

function RulesForm({ detail, busy, error, onSave, offersSso, rules }: SpaceRulesProps & { rules: ChainPolicies }) {
  const t = useT();
  // What the person changed and hasn't saved: the rest follows the chain.
  const [edits, setEdits] = useState<ChainPoliciesChange>({});
  const [checking, setChecking] = useState(false);
  const [problem, setProblem] = useState<'unavailable' | 'unknown'>();
  const [asking, setAsking] = useState<Reach | null>(null);
  const [failed, setFailed] = useState(false);

  const shown = { ...rules, ...edits };
  const change = Object.fromEntries(
    Object.entries(edits).filter(
      ([rule, value]) => JSON.stringify(value) !== JSON.stringify(rules[rule as keyof ChainPolicies]),
    ),
  ) as ChainPoliciesChange;
  const dirty = Object.keys(change).length > 0;
  const off = busy || checking;

  function edit(next: ChainPoliciesChange) {
    setEdits((current) => ({ ...current, ...next }));
    setProblem(undefined);
    setFailed(false);
  }

  async function send() {
    setFailed(false);
    if (await succeeded(onSave(change))) {
      setEdits({});
      setAsking(null);
    } else {
      setFailed(true);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!dirty || off) return;
    setProblem(undefined);
    setFailed(false);
    if (change.requireSso !== true) return send();
    // Turning it on locks people out, so it is said first, and refused where nobody could sign in.
    setChecking(true);
    try {
      const reach = await ssoReach(detail, offersSso);
      if (reach) setAsking(reach);
      else setProblem('unavailable');
    } catch {
      setProblem('unknown');
    } finally {
      setChecking(false);
    }
  }

  const length = shown.masterPassword.minLength;
  const { minutes, action } = shown.sessionTimeout;
  // A value another client set stays choosable.
  const lengths = [...new Set([...LENGTHS, length, rules.masterPassword.minLength])].filter((n) => n > 0);
  const times = [...new Set([...MINUTES, minutes, rules.sessionTimeout.minutes])].filter((n) => n > 0);
  const failure = failed && error ? t(error.id, error.values) : undefined;

  return (
    <section className="card" aria-labelledby="h-rules">
      <div className="card-head">
        <h2 id="h-rules">{t('space.rules.title')}</h2>
      </div>
      <p className="hint">{t('space.rules.intro')}</p>
      <form className="panel-body narrow-form rules" noValidate onSubmit={submit} aria-labelledby="h-rules">
        {SWITCHES.map((rule) => (
          <Toggle
            key={rule}
            label={t(`space.rules.${rule}`)}
            hint={t(`space.rules.${rule}.hint`)}
            checked={shown[rule]}
            disabled={off}
            onChange={(on) => edit({ [rule]: on })}
          />
        ))}
        <Choice
          label={t('space.rules.minLength')}
          hint={t('space.rules.minLength.hint')}
          value={String(length)}
          disabled={off}
          onChange={(value) => edit({ masterPassword: { ...shown.masterPassword, minLength: Number(value) } })}
          options={[
            { value: '0', label: t('space.rules.off') },
            ...lengths
              .sort((a, b) => a - b)
              .map((n) => ({ value: String(n), label: t('space.rules.minLength.value', { count: n }) })),
          ]}
        />
        <Choice
          label={t('space.rules.timeout')}
          hint={t('space.rules.timeout.hint')}
          value={String(minutes)}
          disabled={off}
          onChange={(value) => {
            const next = Number(value);
            edit({
              sessionTimeout:
                next === 0
                  ? { action: 'none', minutes: 0 }
                  : { action: action === 'none' ? 'lock' : action, minutes: next },
            });
          }}
          options={[
            { value: '0', label: t('space.rules.off') },
            ...times
              .sort((a, b) => a - b)
              .map((n) => ({ value: String(n), label: t('space.rules.timeout.value', { count: n }) })),
          ]}
        />
        {minutes > 0 ? (
          <Choice
            label={t('space.rules.timeoutAction')}
            value={action}
            disabled={off}
            onChange={(value) => edit({ sessionTimeout: { action: value === 'log-out' ? 'log-out' : 'lock', minutes } })}
            options={[
              { value: 'lock', label: t('space.rules.timeoutAction.lock') },
              { value: 'log-out', label: t('space.rules.timeoutAction.logOut') },
            ]}
          />
        ) : null}
        {problem ? (
          <Notice tone="error" live>
            <p>{t(`space.rules.sso.${problem}`)}</p>
          </Notice>
        ) : null}
        {failure && !asking ? (
          // Not announced again: the page's own notice already was.
          <Notice tone="error">
            <p>{failure}</p>
          </Notice>
        ) : null}
        <div className="actions">
          <Button type="submit" variant="primary" isDisabled={off || !dirty}>
            {t('space.rules.save')}
          </Button>
        </div>
      </form>
      {rules.accountRecovery ? (
        <ul className="plain">
          <AccountRecovery />
        </ul>
      ) : null}
      <ConfirmDialog
        isOpen={asking !== null}
        onOpenChange={(open) => {
          if (!open) setAsking(null);
        }}
        title={t('space.rules.sso.title')}
        confirmLabel={t('space.rules.sso.confirm')}
        pending={busy}
        error={failure}
        onConfirm={() => void send()}
      >
        {asking && asking.lockedOut.length > 0 ? (
          <>
            <p>{t('space.rules.sso.lockedOut')}</p>
            <Names members={asking.lockedOut} />
          </>
        ) : null}
        {asking && asking.stranded.length > 0 ? (
          <>
            <p>{t('space.rules.sso.stranded')}</p>
            <Names members={asking.stranded} />
          </>
        ) : null}
        {asking && asking.lockedOut.length === 0 && asking.stranded.length === 0 ? (
          <p>{t('space.rules.sso.nobody')}</p>
        ) : null}
      </ConfirmDialog>
    </section>
  );
}
