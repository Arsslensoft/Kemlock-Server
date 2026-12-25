import { useState } from 'react';
import type { SecurityKeyDto, TwoStepSetupDto } from '@/api/twoStep';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { reveal } from '@/ui/reveal';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

/** What a change answers: true when it went through, so the panel that asked can close. */
type Done = Promise<boolean>;

export interface SecondStepsProps {
  /** The account's own address, which the one for mailed codes starts as. */
  accountEmail?: string;
  /** undefined while loading */
  setup: TwoStepSetupDto | undefined;
  /** undefined while loading, or where this browser can not make a security key */
  securityKeys: SecurityKeyDto[] | undefined;
  /** Whether this browser can ask for a security key. */
  securityKeysAvailable: boolean;
  /** Whether the server says the account holds a recovery code. */
  hasRecoveryCode: boolean | undefined;
  /** Whether an authenticator app is on: the card can't see it, and it counts as a second step. */
  totpOn?: boolean;
  /** Whether any second step is on, as the server lists them; the master password proves only while none is. */
  secondStepOn?: boolean | undefined;
  /**
   * Whether adding a security key or turning the email step on asks a fresh proof. The server asks
   * one always; only an account with nothing to prove with (no password, no second step, no key)
   * is let through. Without it, a proof is asked beside a second step that is on.
   */
  proofNeeded?: boolean | undefined;
  /**
   * The account has nothing to prove it with yet (no password, no second step, no passkey): the
   * server adds a second step only after its first passkey, so these rows wait for it.
   */
  passkeyFirst?: boolean | undefined;
  /** Whether the account has a master password to prove with; true when not told. */
  hasPassword?: boolean | undefined;
  /** Answers a fresh proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  busy: boolean;
  actions: {
    /** `proof` is the fresh proof that adding a security key asks for. */
    addSecurityKey: (name: string, proof?: UiProof) => Done;
    /** Mails the one-time code that proves the owner, for turning a second step off. */
    askProof: () => Done;
    removeSecurityKey: (slot: number, proof: UiProof) => Done;
    emailBegin: (address: string) => Done;
    emailConfirm: (address: string, code: string, proof?: UiProof) => Done;
    emailOff: (proof: UiProof) => Done;
    /** The recovery code, or null when the account has none; undefined when the call failed. */
    showRecoveryCode: (proof: UiProof) => Promise<string | null | undefined>;
  };
}

/** The fresh proof that adding a second step beside one that is on asks for: the mailed code. */
function ProofField({
  value,
  onChange,
  onAgain,
  busy,
  keyProof,
  password = false,
  keyOnly = false,
}: {
  value: UiProof;
  onChange: (next: UiProof) => void;
  onAgain: () => void;
  busy: boolean;
  keyProof?: KeyProof | undefined;
  /** No second step is on, so the master password is the proof: nothing is mailed. */
  password?: boolean;
  /** No password and no second step: a key is the one proof there is, and nothing is mailed. */
  keyOnly?: boolean;
}) {
  const t = useT();
  return (
    <>
      {password ? (
        <p className="hint">{t('security.proofAdd.password')}</p>
      ) : keyOnly ? (
        <p className="hint">{t('security.proofAdd.key')}</p>
      ) : (
        <ProofHint sent="security.proofAdd.sent" />
      )}
      <ProofInput
        value={value}
        onChange={onChange}
        keyProof={keyProof}
        busy={busy}
        required={false}
        masterPassword={password}
        passwordOnly
        keyOnly={keyOnly}
      />
      {password || keyOnly ? null : (
        <div className="actions">
          <ProofAgain busy={busy} onPress={onAgain} />
        </div>
      )}
    </>
  );
}

/** What a panel that asks a proof starts with: the password where that is the proof, else a code. */
function startProof(password: boolean): UiProof {
  return password ? { masterPassword: '' } : '';
}

/** What is being turned off, until its proof comes. */
type Removal = { kind: 'email' } | { kind: 'key'; slot: number };

function Tag({ on }: { on: boolean | undefined }) {
  const t = useT();
  if (on === undefined) return null;
  return <span className={on ? 'tag ok' : 'tag off'}>{on ? t('security.on') : t('security.off')}</span>;
}

/** The second steps beyond an authenticator app and passkeys, as rows of the two-step card. */
export function SecondStepsCard({
  setup,
  securityKeys,
  securityKeysAvailable,
  hasRecoveryCode,
  totpOn = false,
  secondStepOn,
  proofNeeded: proofAsked,
  hasPassword = true,
  passkeyFirst = false,
  busy,
  keyProof,
  actions,
  accountEmail = '',
}: SecondStepsProps) {
  const t = useT();
  const loading = setup === undefined;
  // Beside a second step that is on, adding one asks for the same fresh proof as turning one off.
  const anotherOn = totpOn || Boolean(setup?.email) || (securityKeys?.length ?? 0) > 0;
  const stepOn = secondStepOn ?? anotherOn;
  // A proof is asked beside a step that is on, and (as the server does) without one too, unless told not.
  const proofNeeded = proofAsked ?? anotherOn;
  // With no second step on the master password proves it, and nothing is mailed.
  const passwordProof = proofNeeded && !stepOn && hasPassword;
  // With no password and no second step either, only a key can prove it: nothing is mailed.
  const keyOnly = proofNeeded && !stepOn && !hasPassword && keyProof !== undefined;
  const askProof = () => void actions.askProof();
  // Turning a second step off asks for a fresh proof: a code mailed to the account's address.
  const [removing, setRemoving] = useState<Removal | null>(null);
  const [proof, setProof] = useState<UiProof>('');
  // The first step was just turned on here: the recovery code is what is left if it is lost.
  const [justOn, setJustOn] = useState(false);
  async function turnOn(change: Promise<boolean>): Promise<boolean> {
    const first = !stepOn;
    const done = await change;
    if (done && first) setJustOn(true);
    return done;
  }
  function askToRemove(what: Removal) {
    setRemoving(what);
    setProof('');
    void actions.askProof();
  }
  async function remove() {
    if (!removing) return;
    const code = proofValue(proof);
    const done =
      removing.kind === 'key'
        ? await actions.removeSecurityKey(removing.slot, code)
        : await actions.emailOff(code);
    if (done) {
      setRemoving(null);
      setProof('');
    } else {
      // A security key's answer works once, so it is not kept for another try.
      setProof(keepAfterFailure);
    }
  }
  return (
    <>
      {passkeyFirst ? <p className="hint">{t('security.secondSteps.passkeyFirst')}</p> : null}
      <SecurityKeysRows
        keys={securityKeys}
        available={securityKeysAvailable}
        busy={busy || passkeyFirst}
        proofNeeded={proofNeeded}
        password={passwordProof}
        keyOnly={keyOnly}
        keyProof={keyProof}
        onAskProof={askProof}
        onAdd={(name, given) =>
          turnOn(given === undefined ? actions.addSecurityKey(name) : actions.addSecurityKey(name, given))
        }
        onRemove={(slot) => askToRemove({ kind: 'key', slot })}
      />
      <EmailRows
        setup={setup}
        accountEmail={accountEmail}
        busy={busy || passkeyFirst}
        proofNeeded={proofNeeded}
        password={passwordProof}
        keyOnly={keyOnly}
        keyProof={keyProof}
        onAskProof={askProof}
        onBegin={actions.emailBegin}
        onConfirm={(address, code, given) =>
          turnOn(given === undefined ? actions.emailConfirm(address, code) : actions.emailConfirm(address, code, given))
        }
        onOff={() => askToRemove({ kind: 'email' })}
      />
      {removing ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            void remove();
          }}
        >
          <ProofHint sent="security.proof.sent" />
          <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} />
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || proofBlank(proof)}>
              {t('security.proof.confirm')}
            </Button>
            <ProofAgain busy={busy} onPress={() => void actions.askProof()} />
            <Button
              onPress={() => {
                setRemoving(null);
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {justOn && anotherOn ? (
        <div className="panel-body">
          <Notice tone="info" live>
            <p>{t('security.nowRecovery')}</p>
          </Notice>
        </div>
      ) : null}
      <RecoveryRows
        has={loading ? undefined : hasRecoveryCode}
        busy={busy}
        password={!stepOn}
        keyProof={keyProof}
        onAskProof={askProof}
        onShow={actions.showRecoveryCode}
      />
      <p className="hint">
        {setup?.emailOffered === false ? t('security.secondSteps.besideNoMail') : t('security.secondSteps.beside')}
      </p>
    </>
  );
}

function SecurityKeysRows({
  keys,
  available,
  busy,
  proofNeeded,
  password,
  keyOnly,
  keyProof,
  onAskProof,
  onAdd,
  onRemove,
}: {
  keys: SecurityKeyDto[] | undefined;
  available: boolean;
  busy: boolean;
  proofNeeded: boolean;
  password: boolean;
  keyOnly: boolean;
  keyProof?: KeyProof | undefined;
  onAskProof: () => void;
  onAdd: (name: string, proof?: UiProof) => Done;
  onRemove: (slot: number) => void;
}) {
  const t = useT();
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState('');
  const [proof, setProof] = useState<UiProof>('');
  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.method.webauthn')}</div>
          <div className="hint">{t('security.method.webauthn.hint')}</div>
          <div className="hint">{t('security.webauthn.yubikeyHint')}</div>
          {!available ? <div className="hint">{t('security.passkeys.unavailable')}</div> : null}
        </div>
        <Tag on={keys === undefined ? undefined : keys.length > 0} />
        {available && !naming ? (
          <Button
            size="small"
            isDisabled={busy || keys === undefined}
            onPress={() => {
              setNaming(true);
              setProof(startProof(password));
              if (proofNeeded && !password && !keyOnly) onAskProof();
            }}
          >
            {t('security.webauthn.add')}
          </Button>
        ) : null}
      </div>
      {naming ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            const given = name.trim() === '' ? t('security.webauthn.defaultName') : name.trim();
            const code = proofValue(proof);
            void (!proofBlank(code) ? onAdd(given, code) : onAdd(given)).then((done) => {
              if (!done) {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
                return;
              }
              setNaming(false);
              setName('');
              setProof('');
            });
          }}
        >
          <TextInput label={t('security.webauthn.name')} value={name} onChange={setName} placeholder={t('ph.keyName')} />
          {proofNeeded ? (
            <ProofField
              value={proof}
              onChange={setProof}
              onAgain={onAskProof}
              busy={busy}
              keyProof={keyProof}
              password={password}
              keyOnly={keyOnly}
            />
          ) : null}
          <p className="hint">{t('security.webauthn.touch')}</p>
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || (proofNeeded && proofBlank(proof))}>
              {t('security.webauthn.make')}
            </Button>
            <Button
              onPress={() => {
                setNaming(false);
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {keys?.map((key) => (
        <div className="row" key={key.id} data-testid="security-key">
          <div className="grow">{key.name}</div>
          <Button
            size="small"
            isDisabled={busy}
            aria-label={t('security.webauthn.remove', { name: key.name })}
            onPress={() => onRemove(key.id)}
          >
            {t('security.passkeys.removeLabel')}
          </Button>
        </div>
      ))}
    </>
  );
}

function EmailRows({
  setup,
  busy,
  proofNeeded,
  password,
  keyOnly,
  keyProof,
  onAskProof,
  onBegin,
  onConfirm,
  onOff,
  accountEmail,
}: {
  setup: TwoStepSetupDto | undefined;
  /** What the codes' address starts as: most people want them there. */
  accountEmail: string;
  busy: boolean;
  proofNeeded: boolean;
  password: boolean;
  keyOnly: boolean;
  keyProof?: KeyProof | undefined;
  onAskProof: () => void;
  onBegin: (address: string) => Done;
  onConfirm: (address: string, code: string, proof?: UiProof) => Done;
  onOff: () => void;
}) {
  const t = useT();
  const [stage, setStage] = useState<'closed' | 'address' | 'code'>('closed');
  const [address, setAddress] = useState(accountEmail);
  const [code, setCode] = useState('');
  const [proof, setProof] = useState<UiProof>('');
  const on = setup === undefined ? undefined : setup.email !== null;
  function close() {
    setStage('closed');
    setCode('');
    setProof('');
  }
  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.method.email')}</div>
          <div className="hint">
            {setup?.email ? t('security.email.to', { address: setup.email }) : t('security.method.email.hint')}
          </div>
          {setup && !setup.emailOffered ? <div className="hint">{t('security.email.notOffered')}</div> : null}
        </div>
        <Tag on={on} />
        {setup && !on && stage === 'closed' && setup.emailOffered ? (
          <Button size="small" isDisabled={busy} onPress={() => setStage('address')}>
            {t('security.setUp')}
          </Button>
        ) : null}
        {on ? (
          <Button size="small" isDisabled={busy} onPress={onOff}>
            {t('security.turnOff')}
          </Button>
        ) : null}
      </div>
      {stage === 'address' ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            void onBegin(address.trim()).then((done) => {
              if (!done) return;
              setStage('code');
              setProof(startProof(proofNeeded && password));
              // The proof is asked for with the code that is entered, which turns the method on.
              // The master password is typed, not mailed.
              if (proofNeeded && !password && !keyOnly) onAskProof();
            });
          }}
        >
          <TextInput label={t('security.email.address')} type="email" value={address} onChange={setAddress} required placeholder={t('ph.email')} />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || address.trim() === ''}>
              {t('security.email.send')}
            </Button>
            <Button onPress={close}>{t('action.cancel')}</Button>
          </div>
        </form>
      ) : null}
      {stage === 'code' ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            const fresh = proofValue(proof);
            const answered = !proofBlank(fresh)
              ? onConfirm(address.trim(), code.trim(), fresh)
              : onConfirm(address.trim(), code.trim());
            void answered.then((done) => {
              if (done) close();
              // A security key's answer works once, so it is not kept for another try.
              else setProof(keepAfterFailure);
            });
          }}
        >
          <p className="hint">{t('security.email.sent', { address: address.trim() })}</p>
          <TextInput label={t('security.email.code')} value={code} onChange={setCode} mono required placeholder={t('ph.code')} />
          {proofNeeded ? (
            <ProofField
              value={proof}
              onChange={setProof}
              onAgain={onAskProof}
              busy={busy}
              keyProof={keyProof}
              password={password}
              keyOnly={keyOnly}
            />
          ) : null}
          <div className="actions">
            <Button
              type="submit"
              variant="primary"
              isDisabled={busy || code.trim() === '' || (proofNeeded && proofBlank(proof))}
            >
              {t('security.email.confirm')}
            </Button>
            <Button onPress={close}>{t('action.cancel')}</Button>
          </div>
        </form>
      ) : null}
    </>
  );
}

function RecoveryRows({
  has,
  busy,
  password,
  keyProof,
  onAskProof,
  onShow,
}: {
  has: boolean | undefined;
  busy: boolean;
  /** No second step is on, so the master password can be the proof. */
  password: boolean;
  keyProof?: KeyProof | undefined;
  onAskProof: () => void;
  onShow: (proof: UiProof) => Promise<string | null | undefined>;
}) {
  const t = useT();
  const [code, setCode] = useState<string | null | undefined>(undefined);
  // The code proves removals and additions, so showing it asks for a fresh proof first.
  const [asking, setAsking] = useState(false);
  const [proof, setProof] = useState<UiProof>('');
  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.method.recovery')}</div>
          <div className="hint">{t('security.method.recovery.hint')}</div>
        </div>
        <Tag on={has} />
        {code === undefined && !asking ? (
          <Button
            size="small"
            isDisabled={busy}
            onPress={() => {
              setAsking(true);
              setProof('');
              onAskProof();
            }}
          >
            {has === false ? t('security.recovery.make') : t('security.recovery.show')}
          </Button>
        ) : null}
      </div>
      {asking ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            void onShow(proofValue(proof)).then((shown) => {
              if (shown === undefined) {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
                return;
              }
              setCode(shown);
              setAsking(false);
              setProof('');
            });
          }}
        >
          <ProofHint sent="security.recovery.proof" password={password} />
          <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} masterPassword={password} />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || proofBlank(proof)}>
              {has === false ? t('security.recovery.make') : t('security.recovery.show')}
            </Button>
            <ProofAgain busy={busy} onPress={onAskProof} />
            <Button
              onPress={() => {
                setAsking(false);
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {code ? (
        <div ref={reveal} className="panel-body" data-testid="recovery-code">
          <p className="hint">{t('security.recovery.keep')}</p>
          <span className="cmd">
            <code>{code.match(/.{1,4}/g)?.join(' ') ?? code}</code>
            <CopyButton value={code} label={t('security.recovery.copy')} secret big />
          </span>
          <div className="actions">
            <Button onPress={() => setCode(undefined)}>{t('security.recovery.hide')}</Button>
          </div>
        </div>
      ) : null}
      {code === null ? <p className="hint">{t('security.recovery.none')}</p> : null}
    </>
  );
}
