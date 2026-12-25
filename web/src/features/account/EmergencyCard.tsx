import { type FormEvent, type ReactNode, useState } from 'react';
import type { EmergencyKind, GrantViewDto } from '@/api/emergency';
import { useT } from '@/i18n';
import type { Fingerprint } from '@/sharing/bundle';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { FingerprintToCompare, TypeLastGroup } from '@/ui/TypeLastGroup';
import { reveal } from '@/ui/reveal';
import '@/styles/account.css';
import { TextInput } from './controls';
import { awaitsWarning, daysLeft } from './emergencyModel';
import { type KeyProof, ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

export interface EmergencyConfirmState {
  view: GrantViewDto;
  /** undefined while being worked out, null when the bundle can't be read. */
  fingerprint: Fingerprint | null | undefined;
}

export interface EmergencyActions {
  /** Resolves false when the invitation failed, so the form keeps what was typed. */
  invite: (input: { email: string; kind: EmergencyKind; waitDays: number }) => Promise<boolean> | void;
  revoke: (id: string) => void;
  startConfirm: (view: GrantViewDto) => void;
  cancelConfirm: () => void;
  confirm: () => void;
  /** Releases the key now; true when it is done. */
  approve: (id: string, proof: UiProof) => Promise<boolean>;
  reject: (id: string) => void;
  accept: (id: string) => void;
  initiate: (id: string) => void;
  getKey: (id: string) => void;
}

export interface EmergencyCardProps {
  trustedContacts: GrantViewDto[] | undefined;
  /** `false`: the server sends no mail, so only the owner's signed-in devices learn of a request. */
  mailConfigured?: boolean | undefined;
  grantors: GrantViewDto[] | undefined;
  confirming: EmergencyConfirmState | null;
  /** The grantor whose vault is open, and what shows it. */
  released: { grantor: string; kind: EmergencyKind } | null;
  releasedVault?: ReactNode;
  /** What approving early asks: a fresh proof, as replacing the Recovery Kit does. */
  keyProof?: KeyProof | undefined;
  /** No second step is on, so the master password is the proof. */
  passwordProof?: boolean | undefined;
  /** Mails the one-time code that proves the owner. */
  askProof: () => void;
  cryptoAvailable: boolean;
  busy: boolean;
  now?: Date;
  actions: EmergencyActions;
}

export function EmergencyCard({
  trustedContacts,
  mailConfigured,
  grantors,
  confirming,
  released,
  releasedVault,
  keyProof,
  passwordProof = false,
  askProof,
  cryptoAvailable,
  busy,
  now = new Date(),
  actions,
}: EmergencyCardProps) {
  const t = useT();
  const [adding, setAdding] = useState(false);
  const [email, setEmail] = useState('');
  const [wait, setWait] = useState('7');
  // The contact whose Remove was pressed, until the dialog is answered.
  const [removing, setRemoving] = useState<GrantViewDto | null>(null);
  // The request whose Approve was pressed: nothing is released until the owner proves it is them.
  const [approving, setApproving] = useState<string | null>(null);
  const [proof, setProof] = useState<UiProof>('');
  const approvingView = trustedContacts?.find(
    (view) => view.grant.id === approving && view.grant.state === 'recovery-initiated',
  );

  const waitDays = Number.parseInt(wait, 10);
  // Invite waits for an address and a wait the server takes, so pressing it never does nothing.
  const inviteReady = email.trim() !== '' && Number.isInteger(waitDays) && waitDays >= 1 && waitDays <= 90;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!inviteReady) return;
    // A contact reads the vault and nothing else: taking an account over is not offered.
    const done = await actions.invite({ email: email.trim(), kind: 'view', waitDays });
    if (done === false) return;
    setEmail('');
    setAdding(false);
  }

  const fp = confirming?.fingerprint;
  // "Matches" opens once the last group has been typed as the contact's own app shows it.
  const [typedRight, setTypedRight] = useState(false);
  const contactName = confirming?.view.grant.granteeEmail ?? '';

  return (
    <section className="card" aria-labelledby="h-em">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-em">{t('emergency.title')}</h2>
          <p className="hint">{t('emergency.lede')}</p>
        </div>
        <Button size="small" onPress={() => setAdding((open) => !open)}>
          {t('emergency.add')}
        </Button>
      </div>

      {mailConfigured === false ? (
        <div ref={reveal} className="panel-body">
          <Notice tone="warn">
            <p>{t('emergency.noMail')}</p>
          </Notice>
        </div>
      ) : null}

      {confirming ? (
        <div ref={reveal} className="panel-body" role="group" aria-label={t('emergency.confirm.title', { name: contactName })}>
          <h3 className="lbl">{t('emergency.confirm.title', { name: contactName })}</h3>
          <p>{t('emergency.confirm.body', { name: contactName })}</p>
          {fp === undefined ? (
            <p role="status">{t('space.confirm.working')}</p>
          ) : fp === null ? (
            <Notice tone="error" live>
              <p>{t('space.confirm.unreadable', { name: contactName })}</p>
            </Notice>
          ) : (
            <>
              <FingerprintToCompare
                fingerprint={fp.text}
                label={t('space.confirm.fingerprintLabel', { name: contactName })}
              />
              {!fp.consistent ? (
                <Notice tone="error" live>
                  <p>{t('space.confirm.inconsistent')}</p>
                </Notice>
              ) : (
                <TypeLastGroup key={fp.text} fingerprint={fp.text} onMatch={setTypedRight} />
              )}
            </>
          )}
          {!cryptoAvailable ? (
            <Notice tone="warn">
              <p>{t('sharing.unavailable')}</p>
            </Notice>
          ) : null}
          <div className="actions">
            <Button onPress={actions.cancelConfirm}>{t('space.confirm.notNow')}</Button>
            <Button
              variant="primary"
              isDisabled={busy || !fp || !fp.consistent || !typedRight || !cryptoAvailable}
              onPress={actions.confirm}
            >
              {t('space.confirm.matches')}
            </Button>
          </div>
        </div>
      ) : null}

      {trustedContacts === undefined ? (
        <p className="empty" role="status">
          {t('state.loading')}
        </p>
      ) : trustedContacts.length === 0 ? (
        <p className="empty">{t('emergency.none')}</p>
      ) : (
        trustedContacts.map((view) => {
          const { grant } = view;
          const left = daysLeft(grant.dueAt, now);
          return (
            <div className="row" key={grant.id}>
              <div className="grow">
                <div>{grant.granteeEmail}</div>
                <div className="hint">
                  {t('emergency.line', {
                    kind: t(`emergency.kind.${grant.kind}`),
                    days: grant.waitDays,
                  })}
                  {left !== null ? ` · ${t('emergency.due', { days: left })}` : ''}
                </div>
              </div>
              <div className="row-acts">
                <span className={grant.state === 'confirmed' ? 'tag ok' : 'tag warn'}>
                  {t(`emergency.state.${grant.state}`)}
                </span>
                {grant.state === 'accepted' ? (
                  <Button
                    size="small"
                    variant="primary"
                    aria-label={t('emergency.confirmFor', { name: grant.granteeEmail })}
                    onPress={() => actions.startConfirm(view)}
                  >
                    {t('emergency.confirm.start')}
                  </Button>
                ) : null}
                {grant.state === 'recovery-initiated' ? (
                  <>
                    <Button
                      size="small"
                      aria-label={t('emergency.rejectFor', { name: grant.granteeEmail })}
                      isDisabled={busy}
                      onPress={() => actions.reject(grant.id)}
                    >
                      {t('emergency.reject')}
                    </Button>
                    <Button
                      size="small"
                      aria-label={t('emergency.approveFor', { name: grant.granteeEmail })}
                      isDisabled={busy}
                      onPress={() => {
                        setProof('');
                        setApproving(grant.id);
                        askProof();
                      }}
                    >
                      {t('emergency.approve')}
                    </Button>
                  </>
                ) : null}
                <Button
                  size="small"
                  variant="danger"
                  aria-label={t('emergency.removeFor', { name: grant.granteeEmail })}
                  isDisabled={busy}
                  onPress={() => setRemoving(view)}
                >
                  {t('emergency.remove')}
                </Button>
              </div>
            </div>
          );
        })
      )}

      {approvingView ? (
        <form
          ref={reveal}
          className="panel-body"
          aria-label={t('emergency.approve.title', { name: approvingView.grant.granteeEmail })}
          onSubmit={(event) => {
            event.preventDefault();
            if (busy || proofBlank(proof)) return;
            void actions.approve(approvingView.grant.id, proofValue(proof)).then((done) => {
              if (done) {
                setApproving(null);
                setProof('');
              } else {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
              }
            });
          }}
        >
          <h3 className="lbl">{t('emergency.approve.title', { name: approvingView.grant.granteeEmail })}</h3>
          <Notice tone="warn">
            <p>{t('emergency.approve.body', { name: approvingView.grant.granteeEmail })}</p>
          </Notice>
          <ProofHint sent="security.kit.proofSent" password={passwordProof} />
          <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} masterPassword={passwordProof} />
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || proofBlank(proof)}>
              {t('emergency.approve.confirm')}
            </Button>
            <ProofAgain busy={busy} onPress={askProof} />
            <Button
              onPress={() => {
                setApproving(null);
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}

      {adding ? (
        <form className="inline-form" noValidate onSubmit={submit} aria-label={t('emergency.add')}>
          <TextInput label={t('emergency.email')} type="email" value={email} onChange={setEmail} required placeholder={t('ph.email')} />
          <TextInput label={t('emergency.wait')} type="number" min={1} max={90} value={wait} onChange={setWait} placeholder={t('ph.waitDays')} />
          <Button type="submit" variant="primary" isDisabled={busy || !inviteReady}>
            {t('emergency.invite')}
          </Button>
        </form>
      ) : null}

      {grantors && grantors.length > 0 ? (
        <>
          <div className="card-head">
            <h3 className="lbl">{t('emergency.grantors')}</h3>
          </div>
          {grantors.map((view) => {
            const { grant } = view;
            const who = view.grantorEmail ?? grant.grantorId;
            return (
              <div className="row" key={grant.id}>
                <div className="grow">
                  <div>{who}</div>
                  <div className="hint">
                    {t('emergency.line', {
                      kind: t(`emergency.kind.${grant.kind}`),
                      days: grant.waitDays,
                    })}
                    {awaitsWarning(grant, now) ? ` · ${t('emergency.needsWarning')}` : ''}
                  </div>
                </div>
                <div className="row-acts">
                  <span className={grant.state === 'approved' || grant.state === 'confirmed' ? 'tag ok' : 'tag warn'}>
                    {t(grant.state === 'accepted' ? 'emergency.state.acceptedByYou' : `emergency.state.${grant.state}`)}
                  </span>
                  {grant.state === 'invited' ? (
                    <Button
                      size="small"
                      variant="primary"
                      isDisabled={busy}
                      aria-label={t('emergency.acceptFor', { name: who })}
                      onPress={() => actions.accept(grant.id)}
                    >
                      {t('emergency.accept')}
                    </Button>
                  ) : null}
                  {/* A refused request may be made again: the server takes it from either state. */}
                  {grant.state === 'confirmed' || grant.state === 'rejected' ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('emergency.askFor', { name: who })}
                      onPress={() => actions.initiate(grant.id)}
                    >
                      {t('emergency.ask')}
                    </Button>
                  ) : null}
                  {grant.state === 'approved' ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('emergency.keyFor', { name: who })}
                      onPress={() => actions.getKey(grant.id)}
                    >
                      {t('emergency.key')}
                    </Button>
                  ) : null}
                </div>
              </div>
            );
          })}
        </>
      ) : null}

      <ConfirmDialog
        isOpen={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null);
        }}
        title={t('emergency.remove.title', { name: removing?.grant.granteeEmail ?? '' })}
        confirmLabel={t('emergency.remove')}
        onConfirm={() => {
          if (removing) actions.revoke(removing.grant.id);
          setRemoving(null);
        }}
      >
        <p>{t('emergency.remove.body', { name: removing?.grant.granteeEmail ?? '' })}</p>
      </ConfirmDialog>

      {released ? (
        <div ref={reveal} className="panel-body">
          <Notice tone="info" live>
            <b>{t('emergency.released.title', { name: released.grantor })}</b>
            <p>{t(`emergency.released.${released.kind}`)}</p>
          </Notice>
          {releasedVault}
        </div>
      ) : null}
    </section>
  );
}
