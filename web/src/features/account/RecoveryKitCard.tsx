import { mediumDate } from '@/features/vault/kinds';
import { useState } from 'react';
import type { RecoveryKitDto } from '@/api/recoveryKit';
import { useT } from '@/i18n';
import { displayPiece } from '@/lib/kitPiece';
import { Button } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { QrCode } from '@/ui/QrCode';
import { reveal } from '@/ui/reveal';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type UiProof, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

export interface RecoveryKitProps {
  /** undefined while loading; null when the account has no kit */
  kit: RecoveryKitDto | null | undefined;
  /** A kit the key worker made that is not kept yet: its pieces are on screen. */
  making: { pieces: string[]; mismatch: boolean } | null;
  /** Answers a fresh proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  /** Whether a second step is on: the master password proves only while none is. */
  secondStepOn?: boolean;
  /** Whether the account has a master password: only then is the password offered as a proof. */
  hasPassword?: boolean | undefined;
  busy: boolean;
  actions: {
    /** Makes a kit in the key worker; true when its pieces are ready to show. */
    start: () => Promise<void>;
    cancel: () => void;
    /** Mails the one-time code that proves the owner, for replacing or removing a kit. */
    askProof: () => Promise<boolean>;
    /** Keeps the kit when `typed` is one of its pieces; `proof` when it replaces another. */
    confirm: (typed: string, proof?: UiProof) => Promise<boolean>;
    remove: (proof: UiProof) => Promise<boolean>;
  };
}

/** The Recovery Kit as rows of the two-step card: make, make again, remove. */
export function RecoveryKitCard({
  kit,
  making,
  busy,
  keyProof,
  secondStepOn = false,
  hasPassword,
  actions,
}: RecoveryKitProps) {
  const t = useT();
  const [removing, setRemoving] = useState(false);
  const [proof, setProof] = useState<UiProof>('');
  const [typed, setTyped] = useState('');
  const replacing = kit != null;
  const passwordProof = !secondStepOn && hasPassword === true;

  async function begin() {
    setTyped('');
    setProof('');
    if (replacing) void actions.askProof();
    await actions.start();
  }

  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.kit.title')}</div>
          <div className="hint">{t('security.kit.hint')}</div>
          {kit ? (
            <div className="hint">{t('security.kit.made', { when: mediumDate(new Date(kit.createdAt)) })}</div>
          ) : null}
        </div>
        {kit !== undefined ? (
          <span className={kit ? 'tag ok' : 'tag off'}>{kit ? t('security.on') : t('security.off')}</span>
        ) : null}
        {kit === null && !making ? (
          <Button size="small" isDisabled={busy} onPress={() => void begin()}>
            {t('security.kit.make')}
          </Button>
        ) : null}
        {kit && !making && !removing ? (
          <>
            <Button size="small" isDisabled={busy} onPress={() => void begin()}>
              {t('security.kit.regenerate')}
            </Button>
            <Button
              size="small"
              variant="danger"
              isDisabled={busy}
              onPress={() => {
                setProof('');
                setRemoving(true);
                void actions.askProof();
              }}
            >
              {t('security.kit.remove')}
            </Button>
          </>
        ) : null}
      </div>
      {kit && !kit.current ? <Notice tone="warn">{t('security.kit.stale')}</Notice> : null}

      {making ? (
        <form
          ref={reveal}
          className="panel-body kit-sheet"
          onSubmit={(event) => {
            event.preventDefault();
            void actions.confirm(typed, replacing ? proofValue(proof) : undefined).then((done) => {
              if (done) {
                setProof('');
                setTyped('');
              }
            });
          }}
        >
          <Notice tone="warn">{t('security.kit.once')}</Notice>
          {replacing ? <p className="hint">{t('security.kit.replaces')}</p> : null}
          {replacing ? <ProofHint sent="security.kit.proofSent" password={passwordProof} /> : null}
          <ol className="kit-pieces">
            {making.pieces.map((piece, i) => (
              <li key={piece} className="kit-piece">
                <div className="kit-piece-head">
                  <strong>{t('security.kit.piece', { n: i + 1 })}</strong>
                  <CopyButton value={piece} label={t('security.kit.copy', { n: i + 1 })} secret />
                </div>
                <QrCode text={piece} label={t('security.kit.qr', { n: i + 1 })} size={132} />
                <code className="mono kit-text" data-testid={`kit-piece-${i + 1}`}>
                  {displayPiece(piece)}
                </code>
              </li>
            ))}
          </ol>
          <p className="hint">{t('security.kit.apart')}</p>
          <div className="actions kit-noprint">
            <Button onPress={() => window.print()}>{t('security.kit.print')}</Button>
          </div>
          <div className="kit-noprint stack">
            <TextInput label={t('security.kit.confirm')} value={typed} onChange={setTyped} mono required placeholder={t('ph.kitPiece')} />
            {making.mismatch ? <Notice tone="error" live>{t('security.kit.mismatch')}</Notice> : null}
            {replacing ? (
              <ProofInput
                value={proof}
                onChange={setProof}
                keyProof={keyProof}
                busy={busy}
                masterPassword={passwordProof}
              />
            ) : null}
            <div className="actions">
              <Button
                type="submit"
                variant="primary"
                isDisabled={busy || typed.trim() === '' || (replacing && proofBlank(proof))}
              >
                {replacing ? t('security.kit.keepNew') : t('security.kit.keep')}
              </Button>
              {replacing ? <ProofAgain busy={busy} onPress={() => void actions.askProof()} /> : null}
              <Button
                onPress={() => {
                  setProof('');
                  setTyped('');
                  actions.cancel();
                }}
              >
                {t('action.cancel')}
              </Button>
            </div>
          </div>
        </form>
      ) : null}

      {removing ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            void actions.remove(proofValue(proof)).then((done) => {
              if (done) {
                setRemoving(false);
                setProof('');
              }
            });
          }}
        >
          <p className="hint">{t('security.kit.removeBody')}</p>
          <ProofHint sent="security.kit.proofSent" password={passwordProof} />
          <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} masterPassword={passwordProof} />
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || proofBlank(proof)}>
              {t('security.kit.removeConfirm')}
            </Button>
            <ProofAgain busy={busy} onPress={() => void actions.askProof()} />
            <Button
              onPress={() => {
                setRemoving(false);
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </>
  );
}
