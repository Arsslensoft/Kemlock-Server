import { useEffect, useState } from 'react';
import { useUnsavedMark } from '@/features/vault/forms/unsaved';
import { useT } from '@/i18n';
import { displayPiece } from '@/lib/kitPiece';
import { Button } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { QrCode } from '@/ui/QrCode';
import { reveal } from '@/ui/reveal';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type StepProof, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain } from './proofMail';
import type { Described } from './errors';
import type { RotationProgress } from './rotationModel';

/** What the page knows of the account before it rotates: what the rotation removes. */
export interface RotateContact {
  id: string;
  email: string;
  /** The contact's bundle as the server serves it now, base64url; null when it can't be verified. */
  bundle: string | null;
  /**
   * Its fingerprint, worked out here, for the person to compare with the contact's own screen; null
   * when the bundle can't be verified, so the contact can't be kept.
   */
  fingerprint: string | null;
}

export interface RotateImpact {
  /** Emergency contacts the person may keep by comparing their fingerprint. */
  contacts: RotateContact[];
  passkeys: number;
  emergency: number;
  /** People who named this account as their emergency contact: they confirm it again. */
  asContact: number;
  recovery: number;
  hasKit: boolean;
  hasPassword: boolean;
}

/** The outcome the person must see: the new kit to save, and what was removed. */
export interface RotateDone {
  fingerprint: string;
  kit: { kitId: string; pieces: string[] } | null;
  removed: { passkeys: Array<{ id: string; credentialId: string }>; emergency: number; recovery: number };
  /** The server has the new keys but this browser could not finish: the kit is all that is shown. */
  failed?: boolean;
  /** With `failed`: the install's answer never came, so the server may not have the new keys. */
  unknown?: boolean;
  /** The passkeys whose unlock was removed, to add back one by one. */
  passkeys: Array<{ id: string; name: string }>;
}

/** What the kit screen needs beside the pieces. */
export interface KitConfirm {
  pieces: string[];
  /** Whether the install needs a fresh proof, asked here so that saving the kit costs it no time. */
  askProof?: boolean;
  /** Why the last proof was not accepted; nothing has changed. */
  refused?: Described;
  keyProof?: KeyProof;
  /** Why a key's answer could not be had. */
  keyError?: Described;
  busy?: boolean;
}

export interface RotateKeysProps {
  /** undefined while loading */
  impact: RotateImpact | undefined;
  /** The account is in a space or on a federated server: the page does not rotate it. */
  blocked: 'spaces' | 'federated' | null;
  twoStep: boolean;
  /** Whether the account uses a 2SKD Secret Key beside its master password. */
  usesSecretKey?: boolean;
  keyProof?: KeyProof | undefined;
  busy: boolean;
  progress: RotationProgress | null;
  done: RotateDone | null;
  /** The new kit, to be saved and confirmed before the keys are rotated. */
  confirming?: KitConfirm | null;
  /** A new kit was shown and the rotation ended without it: its pieces open nothing. */
  kitUnused?: boolean;
  actions: {
    /** Rotates; true when it was installed. */
    start: (input: {
      password: string;
      secretKey?: string;
      makeKit: boolean;
      emergencyKeep: Record<string, string>;
      proof?: StepProof;
    }) => Promise<boolean>;
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /**
     * Touches the passkey and keeps its unlock again; true when it was kept. `proof` is a fresh
     * proof of the account, which the server asks beside a master password or a second step.
     */
    readdPasskey: (id: string, proof?: UiProof) => Promise<boolean>;
    dismiss: () => void;
    /** True when `typed` is one of the new pieces, and the rotation goes on with `proof`. */
    confirmKit?: (typed: string, proof?: StepProof) => boolean;
    cancelKit?: () => void;
  };
}

/** Holds the hidden-tab auto-lock while a kit is on screen: it is shown this once. */
function KitOnScreen() {
  const mark = useUnsavedMark();
  useEffect(() => mark(), [mark]);
  return null;
}

/** The pieces of a new Recovery Kit, to copy or print. */
function KitPieces({ pieces }: { pieces: string[] }) {
  const t = useT();
  return (
    <>
      <KitOnScreen />
      <Notice tone="warn">{t('security.kit.once')}</Notice>
      <ol className="kit-pieces">
        {pieces.map((piece, i) => (
          <li key={piece} className="kit-piece">
            <strong>{t('security.kit.piece', { n: i + 1 })}</strong>
            <QrCode text={piece} label={t('security.kit.qr', { n: i + 1 })} size={132} />
            <code className="mono kit-text" data-testid={`rotated-kit-piece-${i + 1}`}>
              {displayPiece(piece)}
            </code>
            <CopyButton value={piece} label={t('security.kit.copy', { n: i + 1 })} secret />
          </li>
        ))}
      </ol>
      <div className="actions kit-noprint">
        <Button onPress={() => window.print()}>{t('security.kit.print')}</Button>
      </div>
    </>
  );
}

/** "Rotate account keys": what it does, the password, progress, and the new Recovery Kit. */
export function RotateKeysCard({
  impact,
  blocked,
  twoStep,
  usesSecretKey = false,
  keyProof,
  busy,
  progress,
  done,
  confirming = null,
  kitUnused = false,
  actions,
}: RotateKeysProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [makeKit, setMakeKit] = useState(true);
  const [proof, setProof] = useState<StepProof>('');
  const [typed, setTyped] = useState('');
  const [mismatch, setMismatch] = useState(false);
  const [compared, setCompared] = useState<Set<string>>(new Set());
  // With no password, the way in is a passkey or security key: its fresh answer is required.
  const needsKey = impact !== undefined && !impact.hasPassword;
  // With a new kit the proof is asked on the kit's screen; otherwise here.
  const kitFirst = actions.confirmKit !== undefined && (makeKit || needsKey);
  const asksProof = (twoStep || needsKey) && !kitFirst;
  const [kitProof, setKitProof] = useState<StepProof>('');
  const [readded, setReadded] = useState<Set<string>>(new Set());
  // Storing a passkey's unlock is asked a fresh proof where the account has a master password or a
  // second step: the password while no second step is on, else a code of that step or a key.
  const readdNeedsProof = impact?.hasPassword === true || twoStep;
  const readdPassword = impact?.hasPassword === true && !twoStep;
  const [readdProof, setReaddProof] = useState<UiProof>(readdPassword ? { masterPassword: '' } : '');

  async function submit() {
    setTyped('');
    setKitProof('');
    const emergencyKeep: Record<string, string> = {};
    for (const contact of impact?.contacts ?? []) {
      if (compared.has(contact.id) && contact.bundle !== null) emergencyKeep[contact.id] = contact.bundle;
    }
    const ok = await actions.start({
      password,
      ...(impact?.hasPassword && usesSecretKey ? { secretKey } : {}),
      makeKit,
      emergencyKeep,
      ...(asksProof && !proofBlank(proof) ? { proof: proofValue(proof) } : {}),
    });
    if (ok) {
      setPassword('');
      setSecretKey('');
      setProof('');
      setOpen(false);
    }
  }

  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.rotate.title')}</div>
          <div className="hint">{t('security.rotate.hint')}</div>
        </div>
        {!open && !done && impact && !blocked ? (
          <Button
            size="small"
            isDisabled={busy}
            onPress={() => {
              setOpen(true);
              if (twoStep && !needsKey && !kitFirst) void actions.askProof();
            }}
          >
            {t('security.rotate.start')}
          </Button>
        ) : null}
      </div>
      {blocked ? <Notice tone="warn">{t(`security.rotate.blocked.${blocked}`)}</Notice> : null}

      {open && impact ? (
        <form
          ref={reveal}
          className="panel-body stack"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <p>{t('security.rotate.what')}</p>
          <ul className="hint">
            <li>{t('security.rotate.others')}</li>
            {impact.passkeys > 0 ? <li>{t('security.rotate.passkeys', { n: impact.passkeys })}</li> : null}
            {impact.emergency > 0 ? <li>{t('security.rotate.emergency', { n: impact.emergency })}</li> : null}
            {impact.asContact > 0 ? <li>{t('security.rotate.asContact', { n: impact.asContact })}</li> : null}
            {impact.recovery > 0 ? <li>{t('security.rotate.recovery', { n: impact.recovery })}</li> : null}
            <li>{t('security.rotate.files')}</li>
          </ul>
          {impact.contacts.map((contact) => (
            <label className="check" key={contact.id}>
              <input
                type="checkbox"
                disabled={contact.fingerprint === null}
                checked={compared.has(contact.id)}
                onChange={(event) =>
                  setCompared((held) => {
                    const next = new Set(held);
                    if (event.target.checked) next.add(contact.id);
                    else next.delete(contact.id);
                    return next;
                  })
                }
              />{' '}
              {contact.fingerprint === null ? (
                t('security.rotate.contactUnverified', { email: contact.email })
              ) : (
                <>
                  {t('security.rotate.contact', { email: contact.email })}
                  <code className="mono" data-testid={`contact-fingerprint-${contact.id}`}>
                    {contact.fingerprint}
                  </code>
                </>
              )}
            </label>
          ))}
          <label className="check">
            <input
              type="checkbox"
              checked={makeKit || !impact.hasPassword}
              disabled={!impact.hasPassword}
              onChange={(event) => {
                setMakeKit(event.target.checked);
                // Without a kit the code is asked here, so it is mailed now.
                if (!event.target.checked && twoStep && !needsKey) void actions.askProof();
              }}
            />{' '}
            {impact.hasKit ? t('security.rotate.kitReplace') : t('security.rotate.kitMake')}
          </label>
          {impact.hasPassword ? (
            <TextInput
              label={t('security.rotate.password')}
              type="password"
              value={password}
              onChange={setPassword}
              required
              placeholder={t('ph.masterPassword')}
            />
          ) : null}
          {impact.hasPassword && usesSecretKey ? (
            <TextInput
              label={t('password.secretKeyLabel')}
              hint={t('password.secretKeyHint')}
              value={secretKey}
              onChange={setSecretKey}
              mono
              required
              placeholder={t('ph.secretKey')}
            />
          ) : null}
          {needsKey && !keyProof ? <p className="hint">{t('security.rotate.needPasskey')}</p> : null}
          {needsKey && keyProof && !kitFirst ? <p className="hint">{t('security.rotate.passkeyOnly')}</p> : null}
          {kitFirst && (twoStep || needsKey) ? <p className="hint">{t('security.rotate.proofAfterKit')}</p> : null}
          {asksProof ? (
            <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} />
          ) : null}
          {progress ? (
            <p role="status" className="hint">
              {t(`security.rotate.phase.${progress.phase}`, { done: progress.done, total: progress.total })}
            </p>
          ) : null}
          <div className="actions">
            <Button
              type="submit"
              variant="danger"
              isDisabled={
                busy ||
                (impact.hasPassword && password === '') ||
                (impact.hasPassword && usesSecretKey && secretKey.trim() === '') ||
                (needsKey && (!keyProof || (asksProof && proofBlank(proof)))) ||
                (asksProof && !needsKey && proofBlank(proof) && !keyProof)
              }
            >
              {t('security.rotate.submit')}
            </Button>
            <Button isDisabled={busy} onPress={() => setOpen(false)}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}

      {kitUnused ? <Notice tone="error">{t('security.rotate.kitUnused')}</Notice> : null}

      {confirming ? (
        <form
          ref={reveal}
          className="panel-body kit-sheet"
          onSubmit={(event) => {
            event.preventDefault();
            const given = confirming.askProof ? proofValue(kitProof) : undefined;
            const saved = actions.confirmKit?.(typed, given) === true;
            setMismatch(!saved);
            // A code or a key's answer works once. The piece typed stays, should another be asked.
            if (saved) setKitProof('');
          }}
        >
          <p className="kit-noprint">{t('security.rotate.kitFirst')}</p>
          {confirming.refused ? (
            <div className="kit-noprint">
              <Notice tone="error" live>
                {t('security.rotate.proofAgain')} {t(confirming.refused.id, confirming.refused.values)}
              </Notice>
            </div>
          ) : null}
          <KitPieces pieces={confirming.pieces} />
          <div className="kit-noprint stack">
            <TextInput label={t('security.kit.confirm')} value={typed} onChange={setTyped} mono required placeholder={t('ph.kitPiece')} />
            {mismatch ? (
              <Notice tone="error" live>
                {t('security.kit.mismatch')}
              </Notice>
            ) : null}
            {confirming.askProof ? (
              <>
                <ProofInput
                  value={kitProof}
                  onChange={setKitProof}
                  keyProof={confirming.keyProof}
                  busy={confirming.busy ?? false}
                  keyOnly={needsKey}
                />
                {confirming.keyError ? (
                  <Notice tone="error" live>
                    {t(confirming.keyError.id, confirming.keyError.values)}
                  </Notice>
                ) : null}
                {twoStep && !needsKey ? (
                  <ProofAgain busy={confirming.busy ?? false} onPress={() => void actions.askProof()} />
                ) : null}
              </>
            ) : null}
            <div className="actions">
              <Button type="submit" variant="danger" isDisabled={confirming.askProof === true && proofBlank(kitProof)}>
                {t('security.rotate.submit')}
              </Button>
              <Button
                onPress={() => {
                  setTyped('');
                  setMismatch(false);
                  actions.cancelKit?.();
                }}
              >
                {t('action.cancel')}
              </Button>
            </div>
          </div>
        </form>
      ) : null}

      {done ? (
        <div ref={reveal} className="panel-body kit-sheet" data-testid="rotated">
          {done.failed ? (
            <Notice tone="error">{t(done.unknown ? 'security.rotate.unknownAfter' : 'security.rotate.failedAfter')}</Notice>
          ) : (
            <Notice tone="info">{t('security.rotate.done', { fingerprint: done.fingerprint })}</Notice>
          )}
          {done.removed.passkeys.length + done.removed.emergency + done.removed.recovery > 0 ? (
            <Notice tone="warn">
              {t('security.rotate.removed', {
                passkeys: done.removed.passkeys.length,
                emergency: done.removed.emergency,
                recovery: done.removed.recovery,
              })}
            </Notice>
          ) : null}
          {done.passkeys.length > 0 && readdNeedsProof ? (
            <div className="stack">
              <p className="hint">{t(readdPassword ? 'security.rotate.readd.proofPassword' : 'security.rotate.readd.proofStep')}</p>
              <ProofInput
                value={readdProof}
                onChange={setReaddProof}
                keyProof={keyProof}
                busy={busy}
                required={false}
                masterPassword={readdPassword}
                passwordOnly
              />
              {readdPassword ? null : <ProofAgain busy={busy} onPress={() => void actions.askProof()} />}
            </div>
          ) : null}
          {done.passkeys.map((passkey) => (
            <div className="row" key={passkey.id} data-testid="readd-passkey">
              <div className="grow">
                <div>{passkey.name}</div>
                <div className="hint">{t('security.rotate.readd.hint')}</div>
              </div>
              {readded.has(passkey.id) ? (
                <span className="tag ok">{t('security.passkeys.opens')}</span>
              ) : (
                <Button
                  size="small"
                  isDisabled={busy || (readdNeedsProof && proofBlank(readdProof))}
                  aria-label={t('security.rotate.readd', { name: passkey.name })}
                  onPress={() =>
                    void actions
                      .readdPasskey(passkey.id, readdNeedsProof ? proofValue(readdProof) : undefined)
                      .then((kept) => {
                        // A code or a key's answer works once; the password typed stays for the next one.
                        setReaddProof((held) => (kept && !readdPassword ? '' : keepAfterFailure(held)));
                        if (kept) setReadded((held) => new Set(held).add(passkey.id));
                      })
                  }
                >
                  {t('security.rotate.readd.button')}
                </Button>
              )}
            </div>
          ))}
          {done.kit ? <KitPieces pieces={done.kit.pieces} /> : null}
          <div className="actions kit-noprint">
            <Button onPress={actions.dismiss}>{t('security.rotate.dismiss')}</Button>
          </div>
        </div>
      ) : null}
    </>
  );
}
