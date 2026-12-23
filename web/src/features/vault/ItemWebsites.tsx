// The websites of a login, each with its own match rule (canvas: ItemWebsites). The list and its
// rules are part of the item's ciphertext: the server sees nothing of them.
import { Link, useCanGoBack, useNavigate, useParams, useRouter } from '@tanstack/react-router';
import { useState } from 'react';
import { isApiError } from '@/api/errors';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button, IconButton, buttonClass } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import '@/styles/tools.css';
import '@/styles/item.css';
import { siteProblem } from './forms/siteRows';
import { useVaultActions, useVaultItem } from './hooks';
import { type VaultItem, itemName } from './vault';
import {
  MATCH_RULES,
  type MatchRule,
  type WebsiteRule,
  hintOf,
  isRisky,
  phoneDomains,
  readWebsites,
  ruleLabel,
  writeWebsites,
} from './websites';
import { hostOfWebsite } from '@/lib/psl';

export interface WebsiteRow extends WebsiteRule {
  /** Stable while the row exists, so editing one doesn't move focus to another. */
  key: number;
}

type Described = { id: MessageId; values?: Record<string, string | number> } | undefined;

export function WebsitesView({
  name,
  rows,
  onChange,
  onSave,
  onCancel,
  pending,
  error,
  conflict,
}: {
  name: string;
  rows: WebsiteRow[];
  onChange: (rows: WebsiteRow[]) => void;
  onSave: () => void;
  onCancel: () => void;
  pending?: boolean;
  error?: Described;
  /** The item changed elsewhere since these rows were begun; `onOverwrite` once the change is here. */
  conflict?: { onReload: () => void; onOverwrite?: (() => void) | undefined } | undefined;
}) {
  const t = useT();
  const update = (key: number, patch: Partial<WebsiteRule>) =>
    onChange(rows.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  const add = () => {
    const next = rows.reduce((max, row) => Math.max(max, row.key), 0) + 1;
    onChange([...rows, { key: next, uri: '', match: 'default' }]);
  };
  const phones = phoneDomains(rows);
  const filled = rows.filter((row) => row.uri.trim() !== '');
  // The same check the login form makes of an address.
  const problemOf = (row: WebsiteRow) => siteProblem({ key: String(row.key), uri: row.uri, match: row.match });
  const invalid = rows.some((row) => problemOf(row) !== undefined);
  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">{t('sites.title', { name })}</h1>
          <p className="lede">{t('sites.lede', { count: filled.length })}</p>
        </div>
        <div className="item-actions">
          <Button onPress={onCancel}>{t('action.cancel')}</Button>
          <Button variant="primary" isDisabled={pending || invalid} onPress={onSave}>
            {t('action.save')}
          </Button>
        </div>
      </div>

      {conflict ? (
        <Notice tone="warn" live>
          <p>{t('newItem.conflict')}</p>
          <div className="actions">
            <Button size="small" onPress={conflict.onReload}>
              {t('newItem.conflict.reload')}
            </Button>
            {conflict.onOverwrite ? (
              <Button size="small" onPress={conflict.onOverwrite}>
                {t('newItem.conflict.overwrite')}
              </Button>
            ) : null}
          </div>
        </Notice>
      ) : null}

      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}

      <div className="two-col">
        <section className="card" aria-labelledby="h-sites">
          <div className="card-head">
            <h2 id="h-sites">{t('sites.websites')}</h2>
            <span className="hint">{t('sites.mostlyDefault')}</span>
          </div>
          {rows.map((row, index) => {
            const hint = hintOf(row);
            const problem = problemOf(row);
            const n = index + 1;
            return (
              <div className="website-row" key={row.key}>
                <div className="field">
                  <label htmlFor={`w-uri-${row.key}`}>{t('sites.website', { n })}</label>
                  <input
                    id={`w-uri-${row.key}`}
                    className="mono"
                    type="text"
                    value={row.uri}
                    placeholder="example.co"
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(event) => update(row.key, { uri: event.target.value })}
                  />
                </div>
                <div className="field">
                  <label htmlFor={`w-rule-${row.key}`}>{t('sites.match', { n })}</label>
                  <select
                    id={`w-rule-${row.key}`}
                    value={row.match}
                    onChange={(event) => update(row.key, { match: event.target.value as MatchRule })}
                  >
                    {MATCH_RULES.filter((rule) => !isRisky(rule)).map((rule) => (
                      <option key={rule} value={rule}>
                        {t(ruleLabel(rule))}
                      </option>
                    ))}
                    <optgroup label={t('sites.moreRules')}>
                      {MATCH_RULES.filter(isRisky).map((rule) => (
                        <option key={rule} value={rule}>
                          {t(ruleLabel(rule))}
                        </option>
                      ))}
                    </optgroup>
                  </select>
                </div>
                <IconButton
                  aria-label={t('sites.remove', { site: row.uri === '' ? t('sites.thisWebsite') : row.uri })}
                  onPress={() => onChange(rows.filter((r) => r.key !== row.key))}
                >
                  <Icon name="trash" />
                </IconButton>
                <div className="website-hint">
                  <p className="hint">{t(hint.id, hint.values)}</p>
                  {problem ? (
                    <p className="warn-line" role="alert">
                      <Icon name="alert" />
                      {t(problem)}
                    </p>
                  ) : null}
                  {isRisky(row.match) ? (
                    <p className="warn-line">
                      <Icon name="alert" />
                      {t('sites.risky')}
                    </p>
                  ) : null}
                </div>
              </div>
            );
          })}
          <div className="row">
            <Button size="small" onPress={add}>
              <Icon name="plus" />
              {t('sites.add')}
            </Button>
            <span className="hint">{t('sites.defaultNote')}</span>
          </div>
        </section>

        <div className="stack">
          <section className="card" aria-labelledby="h-view">
            <div className="card-head">
              <h2 id="h-view">{t('sites.preview')}</h2>
              <span className="hint">{t('sites.previewCount', { count: filled.length })}</span>
            </div>
            {filled.map((row) => {
              const hint = hintOf(row);
              return (
                <div className="row" key={row.key}>
                  <Icon name="globe" />
                  <div className="grow">
                    <div className="mono">{hostOfWebsite(row.uri) || row.uri}</div>
                    <div className="hint">{t(hint.id, hint.values)}</div>
                  </div>
                  <span className="tag">{t(ruleLabel(row.match))}</span>
                </div>
              );
            })}
            <div className="row">
              <Icon name="device" />
              <div className="grow">
                <div className="lbl">{t('sites.phones')}</div>
                <div>{phones.length > 0 ? phones.join(', ') : t('sites.nowhere')}</div>
                <div className="hint">{t('sites.phonesNote')}</div>
              </div>
            </div>
          </section>

          <section className="card pad" aria-labelledby="h-apps">
            <h2 id="h-apps">{t('sites.apps')}</h2>
            <dl className="defs">
              <dt>{t('sites.apps.kemlock')}</dt>
              <dd>{t('sites.apps.kemlockBody')}</dd>
              <dt>{t('sites.apps.amethystora')}</dt>
              <dd>{t('sites.apps.amethystoraBody')}</dd>
              <dt>{t('sites.apps.older')}</dt>
              <dd>{t('sites.apps.olderBody')}</dd>
              <dt>{t('sites.apps.server')}</dt>
              <dd>{t('sites.apps.serverBody')}</dd>
            </dl>
          </section>
        </div>
      </div>
    </>
  );
}

function rowsOf(rules: WebsiteRule[]): WebsiteRow[] {
  return rules.map((rule, index) => ({ ...rule, key: index + 1 }));
}

export default function ItemWebsites() {
  const t = useT();
  const navigate = useNavigate();
  const router = useRouter();
  const canGoBack = useCanGoBack();
  const { itemId } = useParams({ strict: false }) as { itemId?: string };
  const { item, isLoading } = useVaultItem(itemId);
  const { save } = useVaultActions();
  // Once the person starts, the edited rows live here with the item as it was then, which Save writes
  // against: a change made elsewhere meanwhile is a conflict to decide, never silently replaced.
  // Until then the rows are the item's own.
  const [held, setHeld] = useState<{ base: VaultItem; rows: WebsiteRow[] } | undefined>(undefined);

  if (isLoading) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  if (!item || item.kind !== 'login') {
    return (
      <div className="empty">
        <h1 className="page-title">{t('item.missing.title')}</h1>
        <p>{t('item.missing.body')}</p>
        <Link to="/vault" className={buttonClass({ variant: 'primary' })}>
          {t('nav.all')}
        </Link>
      </div>
    );
  }
  const rows = held?.rows ?? rowsOf(readWebsites(item.data));
  const base = held?.base ?? item;
  const moved = item.revision > base.revision;
  const stale = isApiError(save.error, 'stale-revision');
  const toItem = () => void navigate({ to: '/vault/$itemId', params: { itemId: item.id }, replace: true });
  const cancel = () => (canGoBack ? router.history.back() : toItem());
  return (
    <WebsitesView
      name={itemName(item)}
      rows={rows}
      onChange={(next) => setHeld((before) => ({ base: before?.base ?? item, rows: next }))}
      conflict={
        moved || stale
          ? {
              onReload: () => {
                setHeld(undefined);
                save.reset();
              },
              onOverwrite: moved
                ? () => {
                    setHeld({ base: item, rows });
                    save.reset();
                  }
                : undefined,
            }
          : undefined
      }
      onCancel={cancel}
      pending={save.isPending}
      error={save.error ? describeError(save.error) : undefined}
      onSave={() =>
        save.mutate(
          { existing: base, kind: base.kind, owner: base.owner, fields: writeWebsites(rows) },
          { onSuccess: toItem },
        )
      }
    />
  );
}
