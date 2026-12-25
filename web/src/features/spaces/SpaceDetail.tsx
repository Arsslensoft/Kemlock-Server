import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useParams } from '@tanstack/react-router';
import { useEffect, useRef, useState } from 'react';
import { useT } from '@/i18n';
import { itemName, vaultStore } from '@/features/vault/vault';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
// The manifest keeper plugs into the space deps here: what a key replacement writes is listed in
// the space's signed manifest.
import { manifestKeeper } from '@/manifest/instance';
import type { MemberViewDto, OffboardedDto } from '@/api/spaces';
import { isApiError } from '@/api/errors';
import { useStillHere } from '@/app/stillHere';
import { decodeB64 } from '@/lib/b64url';
import { type Fingerprint, checkedFingerprint } from '@/sharing/bundle';
import { vaultCrypto } from '@/crypto-port';
import { type Described, describeAccountError } from '../account/errors';
import { useRun } from '../account/useRun';
import { signedInAccount } from './boxes';
import { resealKeys } from './reseal';
import { offersSso, spaceDeps } from './deps';
import { acceptFirstContact } from './chain';
import { acceptRestored, putHeldBy } from '@/features/vault/hooks';
import { NotStored } from '@/lib/errors';
import { createRestoreSteps } from './restoreSteps';
import { RestoreRefused, type RestorePreview, acceptRestoredChain, keepReturned, restorePreview } from './restore';
import { refreshSpaces } from './refresh';
import {
  type SpaceDetail as Detail,
  AlreadyInSpace,
  ChainConflict,
  ChainRefused,
  ReplaceBlocked,
  ReplaceCancelled,
  SpaceNotChecked,
  FenceRefused,
  type SpaceMove,
  acceptUnsignedSpace,
  changeRole,
  confirmMember,
  createCollection,
  createGroup,
  deleteCollection,
  deleteGroup,
  grantAccess,
  inviteMember,
  loadSpaceDetail,
  leaveSpace,
  offboardMember,
  pinMember,
  type ReplaceProgress,
  type Replaced,
  type Resealed,
  itemsToReseal,
  keysAwaitReplacement,
  SpaceMoved,
  confirmMove,
  renameCollection,
  replaceKeys,
  resealItems,
  revokeGrant,
  sealPending,
  setGroupMembers,
  setPolicies,
} from './model';
import { type ConfirmState, SpaceDetailView } from './SpaceDetailView';
import { SpaceFiles } from './SpaceFiles';
import { SpaceRules } from './SpaceRules';
import { MemberNotVerified } from './verify';

/** Why nothing about the people of a moved space changes yet, and what this account can do. */
function describeMove(move: SpaceMove): Described {
  if (move.kind === 'sign') return { id: 'space.error.movedConfirm' };
  if (move.kind === 'unproven') return { id: 'space.error.movedUnproven' };
  if (!move.you) return { id: 'space.error.moved' };
  return move.address
    ? { id: 'space.error.movedYouAt', values: { address: move.address } }
    : { id: 'space.error.movedYou' };
}

/** A member whose keys weren't sealed to gets words of their own; everything else the account screens'. */
function describeSpaceError(error: unknown): Described {
  if (error instanceof MemberNotVerified) {
    return {
      id: 'space.error.notVerified',
      values: { name: error.member.name || error.member.email },
    };
  }
  if (error instanceof RestoreRefused) return { id: `space.restore.refused.${error.reason}` };
  if (error instanceof NotStored) return { id: 'manifest.restore.notStored' };
  if (error instanceof SpaceNotChecked) {
    return { id: error.kind === 'verified' ? 'space.error.chained' : 'space.error.unchecked' };
  }
  // The home of a moved space takes no record until the `fence` is in, whatever else asks first.
  if (error instanceof SpaceMoved) return describeMove(error.move);
  if (error instanceof FenceRefused) {
    if (error.reason === 'bad promotion') return { id: 'space.error.badPromotion' };
    if (error.reason === 'bad epoch') return { id: 'space.error.fenceEpoch' };
    return { id: 'space.error.fenceRefused', values: { reason: error.reason } };
  }
  // A move this page hadn't read when it made the change.
  if (isApiError(error, 'space-chain-refused') && error.problem?.['reason'] === 'bad epoch') {
    return { id: 'space.error.movedUnseen' };
  }
  if (error instanceof ChainRefused) {
    return { id: 'space.error.chainRefused', values: { reason: error.reason } };
  }
  if (error instanceof AlreadyInSpace) return { id: 'space.error.alreadyIn' };
  if (error instanceof ChainConflict) return { id: 'space.error.chainConflict' };
  if (error instanceof ReplaceBlocked) {
    return error.reason === 'too-large'
      ? { id: 'space.error.replaceTooLarge' }
      : error.reason === 'no-manifest'
        ? { id: 'space.error.replaceNoManifest' }
        : error.reason === 'former-signer'
          ? { id: 'space.error.replaceFormerSigner' }
          : { id: 'space.error.replaceUnreadable', values: { count: error.count } };
  }
  return describeAccountError(error);
}

/**
 * Whether there may be an item of the space under an older key version, going by the synced vault:
 * only then is the whole account read from the server to find them. True while nothing is synced.
 */
function mayNeedReseal(detail: Detail): boolean {
  if (detail.trust?.kind !== 'verified') return false;
  if (vaultStore.cursor === undefined) return true;
  const versions = new Map(detail.trust.view.collections.map((c) => [c.id, c.keyVersion]));
  const owner = `space:${detail.view.space.id}`;
  return vaultStore
    .snapshot()
    .some(
      (item) =>
        item.owner === owner && item.collectionId !== undefined && item.keyVersion < (versions.get(item.collectionId) ?? 0),
    );
}

/** The most names the "these would be held" dialog lists. */
const HELD_SHOWN = 100;

export default function SpaceDetail() {
  const t = useT();
  const { spaceId = '' } = useParams({ strict: false }) as { spaceId?: string };
  const navigate = useNavigate();
  const stillHere = useStillHere();
  const queryClient = useQueryClient();
  const key = ['spaces', spaceId] as const;
  const query = useQuery({ queryKey: key, queryFn: () => loadSpaceDetail(spaceDeps, spaceId) });
  // The chain refuses most changes while a key waits to be replaced, and says no more than "invalid"
  const describe = (failure: unknown): Described => {
    if (failure instanceof ChainRefused && query.data && keysAwaitReplacement(query.data)) {
      return { id: 'space.error.keysPending' };
    }
    if (isApiError(failure, 'collection-needs-editor')) {
      const [first] = (failure.problem?.['collections'] as string[] | undefined) ?? [];
      return { id: 'space.error.needsEditor', values: { name: query.data?.collections.find((c) => c.id === first)?.title ?? '' } };
    }
    return describeSpaceError(failure);
  };
  const { run, pending, error } = useRun(describe);
  const [restoreSteps] = useState(() => createRestoreSteps({ putHeldBy, acceptRestored }));
  const [confirming, setConfirming] = useState<ConfirmState | null>(null);
  const [replacing, setReplacing] = useState<ReplaceProgress | null>(null);
  // The items a replacement would hold, and what takes the person's answer back to it.
  // `unreadable`: they are listed but don't open here, rather than not listed.
  const [holding, setHolding] = useState<{ ids: string[]; unreadable: boolean; answer: (go: boolean) => void } | null>(null);
  const confirmHeld = (unreadable: boolean) => (ids: string[]) =>
    new Promise<boolean>((resolve) => {
      setHolding({
        ids,
        unreadable,
        answer: (go) => {
          setHolding(null);
          resolve(go);
        },
      });
    });
  const [replaced, setReplaced] = useState<Replaced | null>(null);
  const [review, setReview] = useState<RestorePreview | null>(null);
  const [toReseal, setToReseal] = useState(0);
  const [resealed, setResealed] = useState<Resealed | null>(null);
  const [offboarded, setOffboarded] = useState<{ name: string; outcome: OffboardedDto } | null>(null);
  // Someone taken out of the space while its page is open: what was read before is no longer theirs to see
  const gone = isApiError(query.error) && query.error.status === 404;
  const detail: Detail | undefined = gone ? undefined : query.data;
  const { api } = spaceDeps;

  // Items left under an old key version (a replacement that stopped halfway, or held items), found
  // from the server's sync, so it is the same after a reload or on another device.
  async function recount(current: Detail | undefined): Promise<void> {
    try {
      setToReseal(current && mayNeedReseal(current) ? (await itemsToReseal(spaceDeps, current)).length : 0);
    } catch {
      // Not read now: the next load tries again.
    }
  }
  useEffect(() => {
    let live = true;
    if (detail?.trust?.kind !== 'verified' || !detail.readable) return undefined;
    if (!mayNeedReseal(detail)) {
      setToReseal(0);
      return undefined;
    }
    // Stops between pages once the page is left or the space changed.
    void itemsToReseal(spaceDeps, detail, () => {
      if (!live) throw new Error('stopped');
    })
      .then((items) => (live ? setToReseal(items.length) : undefined))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [detail]);

  // A member who is awaiting a key this account holds is sealed it now ("Using the state",
  // "Sealing"): once for each state of the chain this browser has loaded, and only by a member
  // who holds keys, so a reader of a space is never asked anything.
  const sealedAt = useRef('');
  useEffect(() => {
    if (!detail || detail.trust?.kind !== 'verified' || !detail.readable || detail.moved) return;
    const head = detail.trust.view.head;
    const at = `${spaceId}:${head?.seq ?? ''}:${head?.link ?? ''}`;
    if (sealedAt.current === at) return;
    sealedAt.current = at;
    void sealPending(spaceDeps, detail)
      .then((sealed) => (sealed ? refreshSpaces(queryClient) : undefined))
      .catch(() => undefined);
  }, [detail, spaceId, queryClient]);

  // The space's home moved to this server and this account is an Owner: only their press of the
  // button signs the confirmation ("`fence`").
  const [confirmed, setConfirmed] = useState('');
  async function confirmTheMove(current: Detail) {
    if (await worked(() => confirmMove(spaceDeps, current).then(() => true))) setConfirmed(spaceId);
    // Part of it may be in, or someone else's: what is left to confirm is read again.
    else await refreshSpaces(queryClient);
  }

  // A restore waits for the members it brought back: once none is left, what was put by is sent.
  useEffect(() => {
    if (restoreSteps.settled(spaceId, detail?.trust)) void run(() => restoreSteps.send(spaceId));
    // `run` is new at every render and only reports what failed.
  }, [detail, spaceId, restoreSteps]);

  /**
   * Runs a change, then reads the space again. A member the browser wouldn't seal to is asked to
   * be confirmed again, when the server lets them be.
   */
  async function change<T>(action: () => Promise<T>): Promise<T | undefined> {
    const result = await run(async () => {
      // The space's list is read while whoever signed it can still write: a change of roles or
      // members then has nothing of theirs left to take on trust when it is signed again below.
      await manifestKeeper.acceptedManifest(`space:${spaceId}`).catch(() => null);
      try {
        return await action();
      } catch (caught) {
        if (caught instanceof MemberNotVerified) {
          // What would put it right: compare the fingerprint of the member the walk ended at, or
          // confirm this member again when their keys changed.
          if (caught.compare) void startConfirm(caught.compare, 'pin');
          else if (caught.member.needsReconfirmation) void startConfirm(caught.member);
        }
        throw caught;
      }
    });
    if (result !== undefined) {
      await refreshSpaces(queryClient);
      void manifestKeeper.recheck(`space:${spaceId}`);
    }
    return result;
  }

  const meIn = (current: Detail) => signedInAccount(spaceDeps, current.view.me.user);

  // `refetchType: 'all'`: the vault query has no observer while this page is shown.
  const retakeVault = () => void queryClient.invalidateQueries({ queryKey: ['vault'], refetchType: 'all' });

  /** Runs a change and says whether it worked, so a form can keep its input when it didn't. */
  async function worked(action: () => Promise<unknown>): Promise<boolean> {
    return (await change(action)) !== undefined;
  }

  function nameOf(user: string): string {
    const member = detail?.members.find((m) => m.user === user);
    if (member?.erased) return t('space.members.erased', { id: user.slice(0, 8) });
    return member ? member.name || member.email : user;
  }

  async function startConfirm(member: MemberViewDto, mode: 'confirm' | 'pin' = 'confirm') {
    setConfirming({ member, fingerprint: undefined, mode });
    let fingerprint: Fingerprint | null = null;
    try {
      fingerprint = await checkedFingerprint(decodeB64(member.publicBundle), (bundle) =>
        vaultCrypto.fingerprint(bundle),
      );
    } catch {
      fingerprint = null;
    }
    setConfirming({ member, fingerprint, mode });
  }

  return (
    <>
      <ConfirmDialog
        isOpen={holding !== null}
        onOpenChange={(open) => {
          if (!open) holding?.answer(false);
        }}
        title={t(holding?.unreadable ? 'space.keys.unreadable.title' : 'space.keys.hold.title')}
        confirmLabel={t('space.keys.hold.confirm')}
        onConfirm={() => holding?.answer(true)}
      >
        <p>
          {t(holding?.unreadable ? 'space.keys.unreadable.body' : 'space.keys.hold.body', {
            count: holding?.ids.length ?? 0,
          })}
        </p>
        <ul>
          {(holding?.ids ?? []).slice(0, HELD_SHOWN).map((id) => {
            const item = vaultStore.items.get(id);
            // The start of its id tells one unreadable item from another.
            return <li key={id}>{item && item.data ? itemName(item) : `${t('space.keys.hold.unnamed')} (${id.slice(0, 8)})`}</li>;
          })}
        </ul>
        {(holding?.ids.length ?? 0) > HELD_SHOWN ? (
          <p>{t('repair.more', { count: (holding?.ids.length ?? 0) - HELD_SHOWN })}</p>
        ) : null}
      </ConfirmDialog>
    <SpaceDetailView
      detail={detail}
      review={review}
      loading={query.isPending}
      loadError={gone ? { id: 'space.error.gone' } : query.error ? describeAccountError(query.error) : undefined}
      confirming={confirming}
      busy={pending}
      error={error}
      offboarded={offboarded}
      replacing={replacing}
      replaced={replaced}
      toReseal={toReseal}
      resealed={resealed}
      cryptoAvailable={spaceDeps.crypto.available}
      moveConfirmed={confirmed === spaceId}
      onBack={() => void navigate({ to: '/spaces' })}
      onReport={() => void navigate({ to: '/spaces/$spaceId/report', params: { spaceId } })}
      actions={{
        confirmMove: () => {
          if (detail) void confirmTheMove(detail);
        },
        invite: (input) => worked(() => inviteMember(spaceDeps, spaceId, input, detail)),
        acceptFirstContact: () => {
          if (!detail) return;
          const restored = detail.trust?.kind === 'first-contact' && detail.trust.restored === true;
          void change(async () => {
            if (restored) await restoreSteps.putBy();
            return acceptFirstContact(spaceDeps, spaceId, meIn(detail));
          }).then((trust) => {
            // Its items open now that the space is trusted: sync at once, which tries them again
            // and checks the signed list against what is then held.
            retakeVault();
            // What this page holds that is newer goes back to the restored server, and the signed
            // list it serves is taken as the base.
            if (restored && trust?.kind === 'verified') {
              // Refused where it can't be stored and that wasn't said: the vault page offers it again.
              void run(() => restoreSteps.send(spaceId));
            }
          });
        },
        reviewRestore: () => {
          if (!detail) return;
          void run(() => restorePreview(spaceDeps, spaceId, meIn(detail))).then((found) => setReview(found ?? null));
        },
        acceptRestore: () => {
          if (!detail || !review) return;
          void change(async () => {
            await restoreSteps.putBy();
            await acceptRestoredChain(spaceDeps, spaceId, meIn(detail), review);
            return true;
          }).then(() => setReview(null));
        },
        dismissRestore: () => setReview(null),
        keepReturned: (members) => {
          if (!detail) return;
          void change(async () => {
            await keepReturned(spaceDeps, spaceId, meIn(detail), members);
            return true;
          });
        },
        acceptUnsigned: () => {
          if (!detail) return;
          void change(() => acceptUnsignedSpace(spaceDeps, spaceId)).then((done) => {
            if (done !== undefined) retakeVault();
          });
        },
        replaceKeys: () => {
          if (!detail) return;
          setReplaced(null);
          setReplacing({ phase: 'reading', done: 0, total: 0 });
          void change(() =>
            replaceKeys(spaceDeps, detail, setReplacing, confirmHeld(false), confirmHeld(true)).catch((caught: unknown) => {
              // The person said no: nothing was sent, and there is nothing to report.
              if (caught instanceof ReplaceCancelled) return undefined;
              throw caught;
            }),
          )
            .then((result) => {
              if (result) setReplaced(result);
            })
            .finally(() => {
              setReplacing(null);
              // A failure partway leaves items to seal again: show them.
              void recount(detail);
            });
        },
        resealItems: () => {
          if (!detail) return;
          setResealed(null);
          setReplacing({ phase: 'reading', done: 0, total: 0 });
          void change(() => resealItems(spaceDeps, detail, setReplacing))
            .then((result) => {
              if (result) setResealed(result);
            })
            .finally(() => {
              setReplacing(null);
              void recount(detail);
            });
        },
        accept: () => void change(() => api.accept(spaceId, 'me')),
        startConfirm: (member) => void startConfirm(member),
        startPin: (member) => void startConfirm(member, 'pin'),
        reseal: async () => !!detail && (await worked(() => resealKeys(spaceDeps, detail))),
        cancelConfirm: () => setConfirming(null),
        confirm: () => {
          const current = confirming;
          if (!detail || !current?.fingerprint) return;
          const member = current.member;
          const fingerprint = current.fingerprint;
          const act = (): Promise<unknown> =>
            current.mode === 'pin'
              ? pinMember(spaceDeps, signedInAccount(spaceDeps, detail.view.me.user), member, fingerprint).then(() => true)
              : confirmMember(spaceDeps, detail, member, fingerprint);
          void change(act).then((done) => {
            if (!done) return;
            setConfirming(null);
            retakeVault();
          });
        },
        changeRole: async (user, role, custom) =>
          !!detail && (await worked(() => changeRole(spaceDeps, detail, user, role, custom))),
        revoke: (user) =>
          detail
            ? change(() => offboardMember(spaceDeps, detail, user, 'revoke', vaultStore.snapshot())).then((outcome) => {
                if (outcome) setOffboarded({ name: nameOf(user), outcome });
                return outcome !== undefined;
              })
            : Promise.resolve(false),
        restore: (user) => void change(() => api.restore(spaceId, user)),
        remove: (user) =>
          detail
            ? change(() => offboardMember(spaceDeps, detail, user, 'remove', vaultStore.snapshot())).then((outcome) => {
                if (outcome) setOffboarded({ name: nameOf(user), outcome });
                return outcome !== undefined;
              })
            : Promise.resolve(false),
        leave: async () => {
          const done = !!detail && (await worked(() => leaveSpace(spaceDeps, detail)));
          if (done) {
            retakeVault();
            if (stillHere()) void navigate({ to: '/spaces' });
          }
          return done;
        },
        createCollection: async (name, parent) =>
          !!detail && (await worked(() => createCollection(spaceDeps, detail, parent ? { name, parent } : { name }))),
        renameCollection: async (id, name) =>
          !!detail && (await worked(() => renameCollection(spaceDeps, detail, id, name))),
        deleteCollection: async (id) =>
          !!detail && (await worked(() => deleteCollection(spaceDeps, detail, id))),
        createGroup: async (name, members) =>
          !!detail && (await worked(() => createGroup(spaceDeps, detail, { name, members }))),
        setGroupMembers: async (id, members) =>
          !!detail && (await worked(() => setGroupMembers(spaceDeps, detail, id, members))),
        deleteGroup: async (id) =>
          !!detail && (await worked(() => deleteGroup(spaceDeps, detail, id))),
        grant: (collection, grantee, permission) => {
          if (!detail) return;
          void change(() => grantAccess(spaceDeps, detail, { collection, grantee, permission }));
        },
        revokeGrant: (collection, grantee) => {
          if (!detail) return;
          void change(() => revokeGrant(spaceDeps, detail, collection, grantee));
        },
      }}
    />
    {detail && (detail.view.me.role === 'owner' || detail.view.me.role === 'admin') ? (
      <SpaceFiles spaceId={spaceId} />
    ) : null}
    {detail ? (
      <SpaceRules
        key={spaceId}
        detail={detail}
        busy={pending}
        error={error}
        onSave={(policies) => worked(() => setPolicies(spaceDeps, detail, policies))}
        offersSso={(email) => offersSso(email)}
      />
    ) : null}
    </>
  );
}
