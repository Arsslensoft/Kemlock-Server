// A space's collections, groups and grants: who can open what. Each card is a list with a small
// form under it, shown only to people whose role lets them change it.
import { type FormEvent, useState } from 'react';
import type { CollectionPermission } from '@/api/spaces';
import { COLLECTION_PERMISSIONS } from '@/api/spaces';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { CheckList, SelectInput, TextInput } from '../account/controls';
import type { Described } from '../account/errors';
import {
  type SpaceDetail,
  canCreateCollections,
  canManageGroups,
  canManageUsers,
  memberLabel,
} from './model';
import { type Done, succeeded, useAsk } from './outcome';

export interface StructureActions {
  createCollection: (name: string, parent?: string) => Done;
  renameCollection: (id: string, name: string) => Done;
  deleteCollection: (id: string) => Done;
  createGroup: (name: string, members: string[]) => Done;
  setGroupMembers: (id: string, members: string[]) => Done;
  deleteGroup: (id: string) => Done;
  grant: (collection: string, grantee: string, permission: CollectionPermission) => void;
  revokeGrant: (collection: string, grantee: string) => void;
}

function CollectionsCard({
  detail,
  busy,
  error,
  actions,
}: {
  detail: SpaceDetail;
  busy: boolean;
  error?: Described | undefined;
  actions: StructureActions;
}) {
  const t = useT();
  const [name, setName] = useState('');
  const [parent, setParent] = useState('');
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null);
  const can = canCreateCollections(detail.view.me);
  const manage = canManageUsers(detail.view.me);
  const removal = useAsk<{ id: string; title: string }>((target) => actions.deleteCollection(target.id));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (name.trim() === '') return;
    // Keep what was typed if it fails, so it can be sent again.
    if (await succeeded(actions.createCollection(name.trim(), parent === '' ? undefined : parent))) {
      setName('');
      setParent('');
    }
  }

  return (
    <section className="card" aria-labelledby="h-collections">
      <div className="card-head">
        <h2 id="h-collections">{t('space.collections.title')}</h2>
      </div>
      {detail.collections.length === 0 ? (
        <p className="empty">{t(manage || can ? 'space.collections.none' : 'space.collections.noneForYou')}</p>
      ) : (
        detail.collections.map((collection) => {
          const title = collection.title ?? t('space.collection.locked');
          const parentTitle = detail.collections.find((c) => c.id === collection.parent)?.title;
          if (renaming?.id === collection.id) {
            const next = renaming.name.trim();
            return (
              <form
                className="row editing"
                key={collection.id}
                noValidate
                onSubmit={(event) => {
                  event.preventDefault();
                  if (busy || next === '') return;
                  void succeeded(actions.renameCollection(collection.id, next)).then((ok) => {
                    if (ok) setRenaming(null);
                  });
                }}
              >
                <div className="grow">
                  <TextInput
                    label={t('space.collections.renameFor', { name: title })}
                    value={renaming.name}
                    onChange={(value) => setRenaming({ id: collection.id, name: value })}
                    placeholder={t('ph.collection')}
                    autoFocus
                  />
                </div>
                <Button onPress={() => setRenaming(null)}>{t('action.cancel')}</Button>
                <Button type="submit" variant="primary" isDisabled={busy || next === ''}>
                  {t('action.save')}
                </Button>
              </form>
            );
          }
          return (
            <div className="row" key={collection.id}>
              <div className="grow">
                <div>{title}</div>
                {parentTitle ? (
                  <div className="hint">{t('space.collections.inside', { name: parentTitle })}</div>
                ) : null}
              </div>
              {collection.staleSince !== null ? (
                <span className="tag warn">{t('space.keysPending')}</span>
              ) : null}
              {manage ? (
                <>
                  <Button
                    size="small"
                    aria-label={t('space.collections.rename', { name: title })}
                    isDisabled={collection.title === null}
                    onPress={() => setRenaming({ id: collection.id, name: collection.title ?? '' })}
                  >
                    {t('space.collections.renameShort')}
                  </Button>
                  <Button
                    size="small"
                    variant="danger"
                    aria-label={t('space.collections.delete', { name: title })}
                    isDisabled={busy}
                    onPress={() => removal.ask({ id: collection.id, title })}
                  >
                    {t('space.collections.deleteShort')}
                  </Button>
                </>
              ) : null}
            </div>
          );
        })
      )}
      {can && detail.readable ? (
        <form className="inline-form" noValidate onSubmit={submit} aria-label={t('space.collections.new')}>
          <TextInput label={t('space.collections.newName')} value={name} onChange={setName} placeholder={t('ph.collection')} />
          <SelectInput
            label={t('space.collections.parent')}
            value={parent}
            onChange={setParent}
            options={[
              { value: '', label: t('space.collections.top') },
              ...detail.collections.map((c) => ({
                value: c.id,
                label: c.title ?? t('space.collection.locked'),
              })),
            ]}
          />
          <Button type="submit" variant="primary" isDisabled={busy || name.trim() === ''}>
            {t('space.collections.add')}
          </Button>
        </form>
      ) : null}
      <ConfirmDialog
        isOpen={removal.target !== null}
        onOpenChange={(open) => {
          if (!open) removal.close();
        }}
        title={t('space.collections.delete', { name: removal.target?.title ?? '' })}
        confirmLabel={t('space.collections.deleteShort')}
        pending={busy}
        error={removal.tried && error ? t(error.id, error.values) : undefined}
        onConfirm={() => void removal.confirm()}
      >
        <p>{t('space.collections.deleteBody')}</p>
      </ConfirmDialog>
    </section>
  );
}

function GroupsCard({
  detail,
  busy,
  error,
  actions,
}: {
  detail: SpaceDetail;
  busy: boolean;
  error?: Described | undefined;
  actions: StructureActions;
}) {
  const t = useT();
  const [name, setName] = useState('');
  const [chosen, setChosen] = useState<string[]>([]);
  const [editing, setEditing] = useState<{ id: string; members: string[] } | null>(null);
  const can = canManageGroups(detail.view.me);
  // An erased account is offered only where it is already in the group being edited.
  const people = detail.members
    .filter((m) => m.state !== 'revoked' && (!m.erased || (editing?.members.includes(m.user) ?? false)))
    .map((m) => ({ value: m.user, label: m.name || m.email }));
  const removal = useAsk<{ id: string; title: string }>((target) => actions.deleteGroup(target.id));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (name.trim() === '') return;
    if (await succeeded(actions.createGroup(name.trim(), chosen))) {
      setName('');
      setChosen([]);
    }
  }

  return (
    <section className="card" aria-labelledby="h-groups">
      <div className="card-head">
        <h2 id="h-groups">{t('space.groups.title')}</h2>
      </div>
      {detail.groups.length === 0 ? (
        <p className="empty">{t('space.groups.none')}</p>
      ) : (
        detail.groups.map((group) => {
          const title = group.title ?? t('space.group.locked');
          return (
            <div key={group.id}>
              <div className="row">
                <div className="grow">
                  <div>{title}</div>
                  <div className="hint">{t('space.groups.count', { count: group.members.length })}</div>
                </div>
                {can ? (
                  <>
                    <Button
                      size="small"
                      aria-label={t('space.groups.editFor', { name: title })}
                      onPress={() =>
                        setEditing(
                          editing?.id === group.id ? null : { id: group.id, members: group.members },
                        )
                      }
                    >
                      {t('space.groups.edit')}
                    </Button>
                    <Button
                      size="small"
                      variant="danger"
                      aria-label={t('space.groups.deleteFor', { name: title })}
                      isDisabled={busy}
                      onPress={() => removal.ask({ id: group.id, title })}
                    >
                      {t('space.groups.delete')}
                    </Button>
                  </>
                ) : null}
              </div>
              {editing?.id === group.id ? (
                <div className="panel-body">
                  <CheckList
                    legend={t('space.groups.members', { name: title })}
                    options={people}
                    selected={editing.members}
                    onChange={(members) => setEditing({ id: group.id, members })}
                  />
                  <div className="actions">
                    <Button onPress={() => setEditing(null)}>{t('action.cancel')}</Button>
                    <Button
                      variant="primary"
                      isDisabled={busy}
                      onPress={() => {
                        void succeeded(actions.setGroupMembers(group.id, editing.members)).then((ok) => {
                          if (ok) setEditing(null);
                        });
                      }}
                    >
                      {t('action.save')}
                    </Button>
                  </div>
                </div>
              ) : null}
            </div>
          );
        })
      )}
      {can && detail.readable ? (
        <form className="panel-body" noValidate onSubmit={submit} aria-label={t('space.groups.new')}>
          <TextInput label={t('space.groups.newName')} value={name} onChange={setName} placeholder={t('ph.groupName')} />
          <CheckList
            legend={t('space.groups.newMembers')}
            options={people}
            selected={chosen}
            onChange={setChosen}
          />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || name.trim() === ''}>
              {t('space.groups.add')}
            </Button>
          </div>
        </form>
      ) : null}
      <ConfirmDialog
        isOpen={removal.target !== null}
        onOpenChange={(open) => {
          if (!open) removal.close();
        }}
        title={t('space.groups.deleteFor', { name: removal.target?.title ?? '' })}
        confirmLabel={t('space.groups.delete')}
        pending={busy}
        error={removal.tried && error ? t(error.id, error.values) : undefined}
        onConfirm={() => void removal.confirm()}
      >
        <p>{t('space.groups.deleteBody')}</p>
      </ConfirmDialog>
    </section>
  );
}

function GrantsCard({
  detail,
  busy,
  actions,
}: {
  detail: SpaceDetail;
  busy: boolean;
  actions: StructureActions;
}) {
  const t = useT();
  const [collection, setCollection] = useState('');
  const [grantee, setGrantee] = useState('');
  const [permission, setPermission] = useState<CollectionPermission>('view');
  const can = canManageUsers(detail.view.me);
  const collectionTitle = (id: string) =>
    detail.collections.find((c) => c.id === id)?.title ?? t('space.collection.locked');
  const granteeLabel = (value: string) => {
    const [kind, id] = value.split(':');
    if (kind === 'group') {
      return detail.groups.find((g) => g.id === id)?.title ?? t('space.group.locked');
    }
    return memberLabel(detail.members, id ?? value);
  };
  const granteeOptions = [
    ...detail.members
      .filter((m) => !m.erased && (m.state === 'confirmed' || m.state === 'accepted' || m.state === 'invited'))
      .map((m) => ({ value: `user:${m.user}`, label: m.name || m.email })),
    ...detail.groups.map((g) => ({
      value: `group:${g.id}`,
      label: t('space.grants.groupLabel', { name: g.title ?? t('space.group.locked') }),
    })),
  ];
  const chosenCollection = collection || detail.collections[0]?.id || '';
  const chosenGrantee = grantee || granteeOptions[0]?.value || '';
  // The chain names every grant; one of a collection this person doesn't see would name nothing they know
  const grants = detail.view.grants.filter((g) => detail.collections.some((c) => c.id === g.collection));
  // Granting what is granted already is no change, and the chain takes no record of one
  const same = detail.view.grants.some(
    (g) => g.collection === chosenCollection && g.grantee === chosenGrantee && g.permission === permission,
  );

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!chosenCollection || !chosenGrantee || same) return;
    actions.grant(chosenCollection, chosenGrantee, permission);
  }

  return (
    <section className="card" aria-labelledby="h-grants">
      <div className="card-head">
        <h2 id="h-grants">{t('space.grants.title')}</h2>
      </div>
      {grants.length === 0 ? (
        <p className="empty">{t('space.grants.none')}</p>
      ) : (
        grants.map((grant) => {
          const who = granteeLabel(grant.grantee);
          const what = collectionTitle(grant.collection);
          return (
            <div className="row" key={`${grant.collection}/${grant.grantee}`}>
              <div className="grow">
                <div>{t('space.grants.line', { who, what })}</div>
                <div className="hint">{t(`space.permission.${grant.permission}`)}</div>
              </div>
              {can ? (
                <Button
                  size="small"
                  aria-label={t('space.grants.revokeFor', { who, what })}
                  isDisabled={busy}
                  onPress={() => actions.revokeGrant(grant.collection, grant.grantee)}
                >
                  {t('space.grants.revoke')}
                </Button>
              ) : null}
            </div>
          );
        })
      )}
      {can && detail.readable && detail.collections.length > 0 ? (
        <form className="inline-form" noValidate onSubmit={submit} aria-label={t('space.grants.new')}>
          <SelectInput
            label={t('space.grants.collection')}
            value={chosenCollection}
            onChange={setCollection}
            options={detail.collections.map((c) => ({
              value: c.id,
              label: c.title ?? t('space.collection.locked'),
            }))}
          />
          <SelectInput
            label={t('space.grants.grantee')}
            value={chosenGrantee}
            onChange={setGrantee}
            options={granteeOptions}
          />
          <SelectInput
            label={t('space.grants.permission')}
            value={permission}
            onChange={(value) => setPermission(value as CollectionPermission)}
            options={COLLECTION_PERMISSIONS.map((p) => ({
              value: p,
              label: t(`space.permission.${p}`),
            }))}
          />
          <Button type="submit" variant="primary" isDisabled={busy || same}>
            {t('space.grants.add')}
          </Button>
          {same ? <p className="hint">{t('space.grants.same', { who: granteeLabel(chosenGrantee) })}</p> : null}
        </form>
      ) : null}
    </section>
  );
}

export function SpaceStructure({
  detail,
  busy,
  error,
  actions,
}: {
  detail: SpaceDetail;
  busy: boolean;
  error?: Described | undefined;
  actions: StructureActions;
}) {
  return (
    <div className="acct-grid">
      <div className="acct-col">
        <CollectionsCard detail={detail} busy={busy} error={error} actions={actions} />
        <GroupsCard detail={detail} busy={busy} error={error} actions={actions} />
      </div>
      <div className="acct-col">
        <GrantsCard detail={detail} busy={busy} actions={actions} />
      </div>
    </div>
  );
}
