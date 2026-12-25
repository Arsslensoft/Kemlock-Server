// Import & export (canvas: ImportExport). Files are read and written in this browser: an imported
// file is parsed by the import worker (kemlock-import as WebAssembly), its items are sealed here and
// then synced; nothing of it is uploaded in the clear.
import { useState } from 'react';
import { NetworkError } from '@/api/errors';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { readBytes } from '@/lib/files';
import { queryClient, session } from '@/app/services';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { PasswordInput } from '@/ui/PasswordInput';
import '@/styles/tools.css';
import { deps as vaultDeps, readBack, useVault, vaultKey } from '@/features/vault/hooks';
import { isHiddenKind } from '@/features/vault/kinds';
import { type VaultItem, isTrashed, vaultStore } from '@/features/vault/vault';
import { type ImportClient, importClient } from '@/import/client';
import {
  type DetectResult,
  type ExportFormat,
  type ImportBatch,
  type ImportErrorCode,
  type ImportFormat,
  ImportWorkerError,
} from '@/import/contract';
import { manifestKeeper } from '@/manifest/instance';
import {
  RESTORE_MAX_BYTES,
  RESTORE_MAX_ITEMS,
  download,
  exportFilename,
  exportItemsOf,
  toCsv,
} from '@/import/exporter';
import { type ImportOutcome, importItems, sourceMark } from '@/import/importItems';
import { readSshKeys } from '@/import/sshKey';
import { type Conversion, type LeftOut, batchToItems } from '@/import/toItems';

export type SourceId = 'auto' | ImportFormat;

export const SOURCES: Array<{ id: SourceId; label: MessageId }> = [
  { id: 'auto', label: 'ie.source.auto' },
  { id: 'bitwarden-json', label: 'ie.source.bitwarden-json' },
  { id: 'bitwarden-csv', label: 'ie.source.bitwarden-csv' },
  { id: 'one-password-pux', label: 'ie.source.one-password-pux' },
  { id: 'one-password-csv', label: 'ie.source.one-password-csv' },
  { id: 'kdbx', label: 'ie.source.kdbx' },
  { id: 'chrome-csv', label: 'ie.source.chrome-csv' },
  { id: 'firefox-csv', label: 'ie.source.firefox-csv' },
  { id: 'safari-csv', label: 'ie.source.safari-csv' },
  { id: 'last-pass-csv', label: 'ie.source.last-pass-csv' },
  { id: 'dashlane-zip', label: 'ie.source.dashlane-zip' },
  { id: 'nord-pass-csv', label: 'ie.source.nord-pass-csv' },
  { id: 'keeper-json', label: 'ie.source.keeper-json' },
  { id: 'proton-pass-json', label: 'ie.source.proton-pass-json' },
  { id: 'proton-pass-zip', label: 'ie.source.proton-pass-zip' },
  { id: 'proton-pass-pgp', label: 'ie.source.proton-pass-pgp' },
  { id: 'enpass-json', label: 'ie.source.enpass-json' },
  { id: 'robo-form-csv', label: 'ie.source.robo-form-csv' },
];

const ERROR_MESSAGES: Record<ImportErrorCode, MessageId> = {
  'too-large': 'ie.error.tooLarge',
  'limit-exceeded': 'ie.error.limit',
  unsupported: 'ie.error.unsupported',
  empty: 'ie.error.empty',
  malformed: 'ie.error.malformed',
  'password-required': 'ie.error.passwordRequired',
  'bad-password': 'ie.error.badPassword',
  'kdf-out-of-bounds': 'ie.error.kdf',
  'account-restricted': 'ie.error.accountRestricted',
  'unsupported-encryption': 'ie.error.encryption',
  'not-utf8': 'ie.error.notUtf8',
  unavailable: 'ie.error.unavailable',
  cancelled: 'ie.error.cancelled',
};

export function importErrorId(error: unknown): MessageId {
  if (error instanceof ImportWorkerError) return ERROR_MESSAGES[error.code];
  const described = describeError(error);
  // The card keeps only the id: a message that needs a number is said without one.
  if (described.values) return 'error.rateLimitedSoon';
  return described.id;
}

/** How many names the list of what is left out shows. */
const LEFT_SHOWN = 50;

/** What the warnings count, by name, so it can be found in the old app and set up again. */
function LeftList({ left }: { left: LeftOut[] }) {
  const t = useT();
  return (
    <details className="hint">
      <summary>{t('ie.left.title')}</summary>
      <ul>
        {left.slice(0, LEFT_SHOWN).map((entry, at) => (
          <li key={at}>
            {t('ie.left.item', {
              name: entry.name || t('ie.left.unnamed'),
              reason: t(`ie.left.${entry.reason}` as MessageId),
            })}
          </li>
        ))}
      </ul>
      {left.length > LEFT_SHOWN ? <p>{t('ie.left.more', { count: left.length - LEFT_SHOWN })}</p> : null}
    </details>
  );
}

/** A place items can be imported into or exported from. */
export interface Scope {
  /** `me` or a space id. */
  id: string;
  label: string;
  /** `user:<uuid>` or `space:<uuid>`: the owner string items carry. */
  owner: string;
  count: number;
  /** A space whose policy turns exports off. */
  exportsOff?: boolean;
}

export interface ImportState {
  fileName?: string | undefined;
  detected?: DetectResult | undefined;
  /** The batch's counts, once the file is read. */
  preview?: { count: number; warnings: Conversion['warnings']; left?: LeftOut[] | undefined } | undefined;
  busy?: 'detecting' | 'reading' | 'importing' | undefined;
  progress?: { done: number; total: number } | undefined;
  imported?: number | undefined;
  /** Entries of the file that were in the vault already, and were not added again. */
  present?: number | undefined;
  /** How far an import that failed got: pressing Import again adds the rest. */
  partial?: { done: number; total: number } | undefined;
  /** The items are saved, but the signed list the other devices check could not be. */
  unlisted?: boolean | undefined;
  error?: MessageId | undefined;
}

/** What an export would leave out, or hold an older version of. */
export interface LeftOutOfExport {
  /** Items this browser can't open. */
  unreadable: number;
  /** Items the server served, or lists, that this browser did not take in. */
  refused: number;
}

export interface ExportOptions {
  format: ExportFormat;
  scopeIds: string[];
  password: string;
  protectFormulas: boolean;
  /** The person was told what is left out and asked for the export all the same. */
  anyway?: boolean;
  /** The person was told the backup can't be restored whole and asked for it all the same. */
  oversize?: boolean;
}

export interface ExportState {
  busy?: boolean | undefined;
  leftOut?: LeftOutOfExport | undefined;
  /** The backup made is more than a restore reads; it is not saved until asked again. */
  oversize?: { count: number; size: number } | undefined;
  done?: string | undefined;
  error?: MessageId | undefined;
}

const EXPORT_FORMATS: Array<{ id: ExportFormat; title: MessageId; hint: MessageId }> = [
  { id: 'kemlock-json', title: 'ie.export.kemlock', hint: 'ie.export.kemlockHint' },
  { id: 'bitwarden-json', title: 'ie.export.bitwarden', hint: 'ie.export.bitwardenHint' },
  { id: 'csv', title: 'ie.export.csv', hint: 'ie.export.csvHint' },
];

export function ImportExportView({
  scopes,
  state,
  exportState,
  onFile,
  onRead,
  onImport,
  onExport,
  onExportCancel,
}: {
  scopes: Scope[];
  state: ImportState;
  exportState: ExportState;
  onFile: (file: File, source: SourceId) => void;
  onRead: (options: { source: SourceId; password: string }) => void;
  onImport: (scopeId: string) => void;
  onExport: (options: ExportOptions) => void;
  onExportCancel: () => void;
}) {
  const t = useT();
  const [source, setSource] = useState<SourceId>('auto');
  const [password, setPassword] = useState('');
  const [target, setTarget] = useState(scopes[0]?.id ?? 'me');
  const [format, setFormat] = useState<ExportFormat>('kemlock-json');
  const [included, setIncluded] = useState<string[]>(scopes.filter((s) => !s.exportsOff).map((s) => s.id));
  const [exportPassword, setExportPassword] = useState('');
  // On unless the person turns it off: a CSV that is opened in a spreadsheet should not run formulas.
  const [protectFormulas, setProtectFormulas] = useState(true);
  const exportReady =
    included.length > 0 && (format === 'csv' || exportPassword.length >= 8) && !exportState.busy;
  const preview = state.preview;
  const asked = state.detected?.encrypted === true;

  return (
    <>
      <div>
        <h1 className="page-title">{t('ie.title')}</h1>
        <p className="lede">{t('ie.lede')}</p>
      </div>

      <div className="two-col">
        <section className="card pad" aria-labelledby="h-imp">
          <h2 id="h-imp">{t('ie.import')}</h2>
          <div className="stack">
            <div className="field">
              <label htmlFor="i-from">{t('ie.from')}</label>
              <select id="i-from" value={source} onChange={(e) => setSource(e.target.value as SourceId)}>
                {SOURCES.map((entry) => (
                  <option key={entry.id} value={entry.id}>
                    {t(entry.label)}
                  </option>
                ))}
              </select>
            </div>

            <label
              htmlFor="i-file"
              className="dropzone"
              onDragOver={(event) => event.preventDefault()}
              onDrop={(event) => {
                event.preventDefault();
                const dropped = event.dataTransfer.files[0];
                if (dropped) onFile(dropped, source);
              }}
            >
              <Icon name="transfer" />
              <span>{t('ie.drop')}</span>
              <span className="hint">
                {state.fileName
                  ? state.detected
                    ? t('ie.detected', {
                        name: state.fileName,
                        format: t(`ie.source.${state.detected.format}` as MessageId),
                      })
                    : state.fileName
                  : t('ie.dropHint')}
              </span>
            </label>
            <input
              id="i-file"
              type="file"
              className="sr"
              onChange={(event) => {
                const chosen = event.target.files?.[0];
                if (chosen) onFile(chosen, source);
              }}
            />

            <div className="field">
              <label htmlFor="i-pw">{t('ie.password')}</label>
              <PasswordInput
                id="i-pw"
                autoComplete="off"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('ph.filePassword')}
              />
              <span className="hint">{asked ? t('ie.passwordNeeded') : t('ie.passwordHint')}</span>
            </div>

            {state.error ? (
              <Notice tone="error" live>
                <p>{t(state.error)}</p>
              </Notice>
            ) : null}

            {preview ? (
              <div className="stack" role="status">
                {state.imported === undefined ? <p>{t('ie.preview', { count: preview.count })}</p> : null}
                {preview.warnings.map((warning) => (
                  <Notice tone="warn" key={warning.code}>
                    <p>{t(`ie.warning.${warning.code}` as MessageId, { count: warning.count })}</p>
                  </Notice>
                ))}
                {preview.left ? <LeftList left={preview.left} /> : null}
                <div className="field">
                  <label htmlFor="i-to">{t('ie.into')}</label>
                  <select id="i-to" value={target} onChange={(e) => setTarget(e.target.value)}>
                    {scopes.map((scope) => (
                      <option key={scope.id} value={scope.id}>
                        {scope.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            ) : null}

            {state.busy === 'importing' && state.progress ? (
              <p role="status" className="hint">
                {t('ie.progress', { done: state.progress.done, total: state.progress.total })}
              </p>
            ) : null}
            {state.imported !== undefined ? (
              <Notice icon="check" live>
                <p>{t('ie.imported', { count: state.imported })}</p>
                {state.present ? <p>{t('ie.present', { count: state.present })}</p> : null}
              </Notice>
            ) : null}
            {state.partial ? (
              <Notice tone="warn" live>
                <p>{t('ie.partial', state.partial)}</p>
              </Notice>
            ) : null}
            {state.unlisted ? (
              <Notice tone="warn" live>
                <p>{t('ie.unlisted')}</p>
              </Notice>
            ) : null}

            <div className="actions">
              {preview ? (
                <Button
                  variant="primary"
                  isDisabled={state.busy !== undefined || preview.count === 0 || state.imported !== undefined}
                  onPress={() => onImport(target)}
                >
                  {t('ie.importCount', { count: preview.count })}
                </Button>
              ) : (
                <Button
                  variant="primary"
                  isDisabled={state.busy !== undefined || state.detected === undefined}
                  onPress={() => onRead({ source, password })}
                >
                  {state.busy === 'reading' ? t('ie.reading') : t('ie.read')}
                </Button>
              )}
            </div>
          </div>
        </section>

        <section className="card pad" aria-labelledby="h-exp">
          <h2 id="h-exp">{t('ie.export')}</h2>
          <div className="stack">
            <fieldset className="pick">
              <legend className="sr">{t('ie.format')}</legend>
              {EXPORT_FORMATS.map((entry) => (
                <label className="pick-opt" key={entry.id}>
                  <input
                    type="radio"
                    name="fmt"
                    checked={format === entry.id}
                    onChange={() => setFormat(entry.id)}
                  />
                  <span>
                    <span>{t(entry.title)}</span>
                    <span className="hint">{t(entry.hint)}</span>
                  </span>
                </label>
              ))}
            </fieldset>
            <fieldset className="pick">
              <legend>{t('ie.include')}</legend>
              {scopes.map((scope) => (
                <div className="check-row" key={scope.id}>
                  <input
                    id={`e-${scope.id}`}
                    type="checkbox"
                    checked={included.includes(scope.id) && !scope.exportsOff}
                    disabled={scope.exportsOff}
                    onChange={() =>
                      setIncluded(
                        included.includes(scope.id)
                          ? included.filter((id) => id !== scope.id)
                          : [...included, scope.id],
                      )
                    }
                  />
                  <label htmlFor={`e-${scope.id}`}>
                    {scope.exportsOff
                      ? t('ie.policyOff', { name: scope.label })
                      : t('ie.scopeCount', { name: scope.label, count: scope.count })}
                  </label>
                </div>
              ))}
              <span className="hint">{t('ie.export.noTrash')}</span>
            </fieldset>
            {format !== 'csv' ? (
              <div className="field">
                <label htmlFor="e-pw">{t('ie.newPassword')}</label>
                <PasswordInput
                  id="e-pw"
                  autoComplete="new-password"
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                  placeholder={t('ph.exportPassword')}
                />
                <span className="hint">{t('ie.newPasswordHint')}</span>
              </div>
            ) : (
              <>
                <div className="check-row">
                  <input
                    id="e-protect"
                    type="checkbox"
                    checked={protectFormulas}
                    onChange={(e) => setProtectFormulas(e.target.checked)}
                  />
                  <label htmlFor="e-protect">{t('ie.csvProtect')}</label>
                </div>
                <span className="hint">{t('ie.csvProtectHint')}</span>
                <Notice tone="warn">
                  <p>{t('ie.csvWarning')}</p>
                  <p>{t('ie.csvFormulas')}</p>
                </Notice>
              </>
            )}
            {exportState.error ? (
              <Notice tone="error" live>
                <p>{t(exportState.error)}</p>
              </Notice>
            ) : null}
            {exportState.leftOut ? (
              <Notice tone="warn" live>
                {exportState.leftOut.unreadable > 0 ? (
                  <p>{t('ie.export.unreadable', { count: exportState.leftOut.unreadable })}</p>
                ) : null}
                {exportState.leftOut.refused > 0 ? (
                  <p>{t('ie.export.refused', { count: exportState.leftOut.refused })}</p>
                ) : null}
                <div className="actions">
                  <Button
                    isDisabled={!exportReady}
                    onPress={() =>
                      onExport({ format, scopeIds: included, password: exportPassword, protectFormulas, anyway: true })
                    }
                  >
                    {t('ie.export.anyway')}
                  </Button>
                  <Button onPress={onExportCancel}>{t('ie.export.cancel')}</Button>
                </div>
              </Notice>
            ) : null}
            {exportState.oversize ? (
              <Notice tone="warn" live>
                <p>{t('ie.export.oversize', exportState.oversize)}</p>
                <div className="actions">
                  <Button
                    isDisabled={!exportReady}
                    onPress={() =>
                      onExport({
                        format,
                        scopeIds: included,
                        password: exportPassword,
                        protectFormulas,
                        anyway: true,
                        oversize: true,
                      })
                    }
                  >
                    {t('ie.export.saveAnyway')}
                  </Button>
                  <Button onPress={onExportCancel}>{t('ie.export.cancel')}</Button>
                </div>
              </Notice>
            ) : null}
            {exportState.done ? (
              <Notice>
                <p role="status">{t('ie.exported', { name: exportState.done })}</p>
              </Notice>
            ) : null}
            <div className="actions">
              <Button
                variant="primary"
                isDisabled={!exportReady}
                onPress={() =>
                  onExport({ format, scopeIds: included, password: exportPassword, protectFormulas })
                }
              >
                {t('ie.exportButton')}
              </Button>
            </div>
          </div>
        </section>
      </div>
    </>
  );
}

/** What the screen does with a client and a vault: kept apart from React so a test drives it. */
export interface ImportFlowDeps {
  client: ImportClient;
  items: () => VaultItem[];
  /** Takes in what the server holds now, before an export. */
  refresh?: () => Promise<unknown>;
  /** How many items of `owners` the server served or lists that this browser did not take in. */
  refused?: (owners: ReadonlySet<string>) => number;
  scopes: Scope[];
  importInto: (
    conversion: Conversion,
    owner: string,
    onProgress: (done: number, total: number) => void,
  ) => Promise<ImportOutcome>;
  /** Whether the manifest that lists what was written could not be saved. */
  notListed?: () => boolean;
  now?: () => Date;
  /** Hands a file to the browser; a test passes its own. */
  save?: typeof download;
}

export function ImportExportScreen({ deps }: { deps: ImportFlowDeps }) {
  const [state, setState] = useState<ImportState>({});
  const [exportState, setExportState] = useState<ExportState>({});
  const [file, setFile] = useState<{ bytes: Uint8Array; detected: DetectResult } | undefined>(undefined);
  const [conversion, setConversion] = useState<Conversion | undefined>(undefined);

  async function onFile(chosen: File): Promise<void> {
    setConversion(undefined);
    setFile(undefined);
    setState({ fileName: chosen.name, busy: 'detecting' });
    try {
      const bytes = await readBytes(chosen);
      const detected = await deps.client.detect(bytes);
      setFile({ bytes, detected });
      setState({ fileName: chosen.name, detected });
    } catch (error) {
      setState({ fileName: chosen.name, error: importErrorId(error) });
    }
  }

  async function onRead(options: { source: SourceId; password: string }): Promise<void> {
    if (!file) return;
    setState((s) => ({ ...s, busy: 'reading', error: undefined }));
    try {
      const format = options.source === 'auto' ? file.detected.format : options.source;
      const source = await sourceMark(file.bytes, format);
      const batch: ImportBatch = await deps.client.parse(file.bytes, {
        format,
        ...(options.password === '' ? {} : { password: options.password }),
      });
      const made = batchToItems(batch, undefined, undefined, await readSshKeys(batch));
      setConversion({ ...made, source });
      const preview = { count: made.items.length, warnings: made.warnings, left: made.left };
      setState((s) => ({ ...s, busy: undefined, preview }));
    } catch (error) {
      setState((s) => ({ ...s, busy: undefined, error: importErrorId(error) }));
    }
  }

  async function onImport(scopeId: string): Promise<void> {
    const scope = deps.scopes.find((s) => s.id === scopeId);
    if (!conversion || !scope) return;
    const total = conversion.items.length;
    setState((s) => ({ ...s, busy: 'importing', error: undefined, partial: undefined, progress: { done: 0, total } }));
    let saved = 0;
    try {
      const { imported, present } = await deps.importInto(conversion, scope.owner, (done, of) => {
        saved = done;
        setState((s) => ({ ...s, progress: { done, total: of } }));
      });
      setState((s) => ({ ...s, busy: undefined, imported, present, progress: undefined, unlisted: deps.notListed?.() }));
    } catch (error) {
      setState((s) => ({
        ...s,
        busy: undefined,
        error: importErrorId(error),
        progress: undefined,
        partial: { done: saved, total },
        unlisted: deps.notListed?.(),
      }));
    }
  }

  async function onExport(options: ExportOptions): Promise<void> {
    setExportState({ busy: true });
    try {
      const owners = new Set(
        deps.scopes.filter((s) => options.scopeIds.includes(s.id) && !s.exportsOff).map((s) => s.owner),
      );
      const now = (deps.now ?? (() => new Date()))();
      await deps.refresh?.();
      const items = deps.items().filter((item) => owners.has(item.owner));
      // A backup that is missing something must not look complete.
      const leftOut: LeftOutOfExport = {
        unreadable: items.filter((item) => item.data === null).length,
        refused: deps.refused?.(owners) ?? 0,
      };
      if (!options.anyway && leftOut.unreadable + leftOut.refused > 0) {
        setExportState({ leftOut });
        return;
      }
      if (options.format === 'csv') {
        const { csv } = toCsv(items, { protectFormulas: options.protectFormulas });
        const name = exportFilename('klavidor-export', 'csv', now);
        (deps.save ?? download)(csv, name, 'text/csv');
        setExportState({ done: name });
        return;
      }
      const entries = exportItemsOf(items, owners);
      const result = await deps.client.exportEncrypted(options.format, entries, options.password);
      // A backup that can't be restored whole must not be taken for one that can.
      const tooBig = entries.length > RESTORE_MAX_ITEMS || result.bytes.length > RESTORE_MAX_BYTES;
      if (options.format === 'kemlock-json' && tooBig && !options.oversize) {
        setExportState({ oversize: { count: entries.length, size: Math.ceil(result.bytes.length / (1024 * 1024)) } });
        return;
      }
      (deps.save ?? download)(result.bytes, result.filename, result.mime);
      setExportState({ done: result.filename });
    } catch (error) {
      setExportState({ error: importErrorId(error) });
    }
  }

  return (
    <ImportExportView
      scopes={deps.scopes}
      state={state}
      exportState={exportState}
      onFile={(chosen) => void onFile(chosen)}
      onRead={(options) => void onRead(options)}
      onImport={(scopeId) => void onImport(scopeId)}
      onExport={(options) => void onExport(options)}
      onExportCancel={() => setExportState({})}
    />
  );
}

/**
 * Runs an import and publishes the vault however it ends: items saved before a failure are in the
 * store already, and would not be listed until the next sync if only a success published them.
 * `list` then saves the signed list of what was written, and is waited for: the other devices hold
 * back an item no list names, so an import is not done before it is.
 */
export async function importThenPublish<T>(
  run: () => Promise<T>,
  publish: () => void,
  list: () => Promise<void> = async () => undefined,
): Promise<T> {
  try {
    return await run();
  } finally {
    publish();
    // A list that can't be saved is reported by the keeper (`notListed`), not thrown over the result.
    await list().catch(() => undefined);
  }
}

/** One import of this browser at a time: two tabs reading one file must not both write it. */
function alone<T>(run: () => Promise<T>): Promise<T> {
  const locks = typeof navigator === 'undefined' ? undefined : (navigator.locks as LockManager | undefined);
  return locks ? (locks.request('kemlock-import', run) as Promise<T>) : run();
}

/** Writes an imported batch as every other vault write is made: signed, and listed in the manifest. */
export function importIntoVault(
  conversion: Conversion,
  owner: string,
  onProgress: (done: number, total: number) => void,
): Promise<ImportOutcome> {
  return alone(async () => {
    // What an earlier run stored, its answer lost or in another tab, is read before anything is
    // written.
    if (!(await readBack())) throw new NetworkError('the vault could not be read');
    const epoch = vaultStore.epoch;
    return importThenPublish(
      () => importItems(vaultDeps, vaultStore, conversion.items, owner, onProgress, conversion.source),
      () => {
        // Not after a lock or a sign-out: that would put the opened items back in memory.
        if (vaultStore.epoch === epoch) queryClient.setQueryData(vaultKey, vaultStore.snapshot());
      },
      async () => {
        await manifestKeeper.settled();
        await manifestKeeper.flush();
      },
    );
  });
}

/** Refusals that leave an item out of the store, or an older version of it in there. */
const NOT_TAKEN_IN = new Set(['forged', 'unsigned', 'after-removal', 'missing']);

export function refusedItems(owners: ReadonlySet<string>): number {
  const { items, unchecked = [] } = manifestKeeper.getWarning();
  return [...items, ...unchecked].filter((finding) => {
    if (!owners.has(finding.owner) || !NOT_TAKEN_IN.has(finding.verdict)) return false;
    // Not one a later, accepted copy has since caught up with.
    const held = vaultStore.items.get(finding.id);
    return !held || held.revision < (finding.revision ?? finding.manifestRevision ?? 0);
  }).length;
}

/**
 * Takes in what the server holds now, before an export; fails rather than leave the file to be
 * written from what is held: stale, or, after a lock, empty.
 */
export async function refreshForExport(): Promise<void> {
  const epoch = vaultStore.epoch;
  if (!(await readBack())) throw new NetworkError('the vault could not be read');
  if (vaultStore.epoch !== epoch) throw new ImportWorkerError('cancelled');
}

export default function ImportExport() {
  const t = useT();
  const { active, isLoading } = useVault();
  if (isLoading) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  const owner = `user:${session.getState().userId ?? ''}`;
  const mine = active.filter((item) => item.owner === owner);
  const scopes: Scope[] = [{ id: 'me', label: t('ie.myVault'), owner, count: mine.length }];
  const deps: ImportFlowDeps = {
    client: importClient,
    // Read from the store, not from this render: an export refreshes it first.
    items: () => vaultStore.snapshot().filter((item) => !isHiddenKind(item.kind) && !isTrashed(item)),
    refresh: refreshForExport,
    refused: refusedItems,
    scopes,
    importInto: importIntoVault,
    notListed: () => manifestKeeper.getWarning().publishFailed,
  };
  return <ImportExportScreen deps={deps} />;
}
