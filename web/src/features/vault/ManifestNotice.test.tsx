import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NO_WARNING, type ManifestWarning } from '@/manifest/keeper';
import { renderWithIntl } from '@/test/render';
import { KeptNoticeView, ManifestNoticeView, OfferedNoticeView } from './ManifestNotice';

const OWN = 'user:99999999-9999-4999-8999-999999999999';
const ID = '11111111-1111-4111-8111-111111111111';

describe('ManifestNoticeView', () => {
  it('shows nothing when all is as signed', () => {
    const { container } = renderWithIntl(<ManifestNoticeView warning={NO_WARNING} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('counts what is older, missing and back, and says what to do', () => {
    const warning: ManifestWarning = {
      manifests: [],
      publishFailed: false,
      items: [
        { owner: OWN, id: ID, verdict: 'rolled-back', revision: 1, manifestRevision: 2 },
        { owner: OWN, id: `${ID}x`, verdict: 'rolled-back', revision: 1, manifestRevision: 2 },
        { owner: OWN, id: 'b', verdict: 'missing', manifestRevision: 2 },
        { owner: OWN, id: 'c', verdict: 'resurrected', revision: 3 },
        { owner: OWN, id: 'd', verdict: 'deleted', revision: 4, manifestRevision: 3 },
        { owner: OWN, id: 'e', verdict: 'implausible', revision: 9e9, manifestRevision: 3 },
        { owner: OWN, id: 'k', verdict: 'conflict', revision: 3, manifestRevision: 3 },
      ],
    };
    renderWithIntl(<ManifestNoticeView warning={warning} />);
    expect(screen.getByRole('status')).toHaveTextContent("What the server holds doesn't match what your devices signed");
    expect(screen.getByText('2 items are older than your devices last saw them.')).toBeInTheDocument();
    expect(screen.getByText('1 item your devices saw is missing.')).toBeInTheDocument();
    expect(screen.getByText('1 deleted item came back.')).toBeInTheDocument();
    expect(screen.getByText(/1 item was deleted without a signature/)).toBeInTheDocument();
    expect(screen.getByText('1 item has a revision it could not have reached.')).toBeInTheDocument();
    expect(screen.getByText('1 item changed at the same revision.')).toBeInTheDocument();
    expect(screen.getByText(/tell your administrator/)).toBeInTheDocument();
  });

  it('says what a revision refused for its signature was', () => {
    const warning: ManifestWarning = {
      manifests: [],
      publishFailed: false,
      items: [
        { owner: OWN, id: 'f', verdict: 'forged', revision: 5 },
        { owner: OWN, id: 'g', verdict: 'unsigned', revision: 6 },
        { owner: OWN, id: 'h', verdict: 'unsigned', revision: 7 },
      ],
    };
    renderWithIntl(<ManifestNoticeView warning={warning} />);
    expect(screen.getByText(/1 change to an item carries a signature that is not its writer/)).toBeInTheDocument();
    expect(screen.getByText(/2 changes to items have no signature and are in no signed list yet/)).toBeInTheDocument();
  });

  it.each([
    ['rolled-back' as const, /older signed list of items than this browser has already seen/],
    ['invalid' as const, /could not be verified/],
    ['dropped' as const, /no signed list of items, though this browser has seen one/],
  ])('says what is wrong with a manifest that is %s', (problem, words) => {
    renderWithIntl(<ManifestNoticeView warning={{ manifests: [{ owner: OWN, problem }], items: [], publishFailed: false }} />);
    expect(screen.getByText(words)).toBeInTheDocument();
  });

  it('says only that when the signed list could not be saved', () => {
    renderWithIntl(<ManifestNoticeView warning={{ manifests: [], items: [], publishFailed: true }} />);
    expect(screen.getByText(/could not save the signed list of your items/)).toBeInTheDocument();
    expect(screen.queryByText(/doesn't match what your devices signed/)).not.toBeInTheDocument();
    expect(screen.queryByText(/tell your administrator/)).not.toBeInTheDocument();
  });

  it('says each problem once, however many owners have it', () => {
    renderWithIntl(
      <ManifestNoticeView
        warning={{
          manifests: [
            { owner: OWN, problem: 'invalid' },
            { owner: 'space:44444444-4444-4444-8444-444444444444', problem: 'invalid' },
          ],
          items: [],
          publishFailed: false,
        }}
      />,
    );
    expect(screen.getAllByText(/could not be verified/)).toHaveLength(1);
  });

  it('offers a restore only where one explains the refusal', () => {
    const restored = vi.fn();
    const former = { manifests: [{ owner: OWN, problem: 'former-signer' as const }], items: [], publishFailed: false };
    const { unmount } = renderWithIntl(<ManifestNoticeView warning={former} onRestored={restored} />);
    expect(screen.getByText(/signed by someone who can no longer edit it/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'The server was restored from a backup' })).not.toBeInTheDocument();
    unmount();
    const older = { manifests: [{ owner: OWN, problem: 'rolled-back' as const }], items: [], publishFailed: false };
    renderWithIntl(<ManifestNoticeView warning={older} onRestored={restored} />);
    expect(screen.getByRole('button', { name: 'The server was restored from a backup' })).toBeInTheDocument();
  });

  it('asks to compare a space new to this browser, with no alarm and no restore', async () => {
    const compare = vi.fn();
    const space = '5355391f-314e-4b80-94e5-8e4837ee555a';
    const warning = { manifests: [{ owner: `space:${space}`, problem: 'uncompared' as const }], items: [], publishFailed: false };
    renderWithIntl(<ManifestNoticeView warning={warning} onRestored={vi.fn()} onCompare={compare} />);
    expect(screen.getByText("A shared space isn't checked in this browser yet")).toBeInTheDocument();
    expect(screen.queryByText(/doesn't match what your devices signed/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'The server was restored from a backup' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Open the space' }));
    expect(compare).toHaveBeenCalledWith(space);
  });

  it('says calmly that items of unchecked spaces are not open yet, with one card and a link', async () => {
    const spaces = vi.fn();
    const held = (id: string, owner: string) => ({ owner, id, verdict: 'unsigned' as const, revision: 1 });
    const unchecked = [held('a', 'space:one'), held('b', 'space:one'), held('c', 'space:two')];
    const warning = {
      manifests: [{ owner: 'space:one', problem: 'uncompared' as const }],
      items: [],
      unchecked,
      publishFailed: false,
    };
    renderWithIntl(<ManifestNoticeView warning={warning} onRestored={vi.fn()} onSpaces={spaces} />);
    expect(screen.getByText('3 items in 2 spaces open once you have checked those spaces in this browser.')).toBeInTheDocument();
    expect(screen.queryByText("A shared space isn't checked in this browser yet")).not.toBeInTheDocument();
    expect(screen.queryByText(/doesn't match what your devices signed|someone tampering|no signature/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'The server was restored from a backup' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Go to Spaces' }));
    expect(spaces).toHaveBeenCalled();
  });

  it('names what a new list would leave out, and signs only when told', async () => {
    const leaveOut = vi.fn();
    renderWithIntl(
      <ManifestNoticeView
        warning={{ manifests: [], items: [], publishFailed: false, leftOut: [{ owner: OWN, ids: [ID] }] }}
        onLeaveOut={leaveOut}
        nameOf={() => 'Router'}
      />,
    );
    expect(screen.getByText('Router')).toBeInTheDocument();
    expect(leaveOut).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Sign without them' }));
    expect(leaveOut).toHaveBeenCalledWith(OWN);
  });
});

describe('KeptNoticeView', () => {
  it('names what a restore has not sent, and offers copies only where the server differs', () => {
    const item = { id: ID, owner: OWN, kind: 'login', revision: 3, data: { name: 'Router' } };
    const nothing = () => undefined;
    const { unmount } = renderWithIntl(
      <KeptNoticeView items={[item]} onRetry={nothing} onCopy={nothing} onDiscard={nothing} onDeleteAgain={nothing} onLeave={nothing} />,
    );
    expect(screen.getByText('Router: not sent yet')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Keep my versions as copies' })).not.toBeInTheDocument();
    unmount();
    renderWithIntl(
      <KeptNoticeView items={[{ ...item, differs: true }]} onRetry={nothing} onCopy={nothing} onDiscard={nothing} onDeleteAgain={nothing} onLeave={nothing} />,
    );
    expect(screen.getByText('Router: the server has another version')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Keep my versions as copies' })).toBeInTheDocument();
  });

  it('says on the offer why one was not sent, and keeps it as a copy when asked', async () => {
    const offered = { id: ID, owner: OWN, kind: 'login', revision: 3, data: { name: 'Router' }, differs: true };
    const copy = vi.fn();
    const nothing = () => undefined;
    renderWithIntl(
      <OfferedNoticeView items={[offered]} error="Couldn't copy it" onSend={nothing} onCopy={copy} onDiscard={nothing} />,
    );
    expect(screen.getByText("Couldn't copy it")).toBeInTheDocument();
    expect(screen.getByText('Router: the server has another version')).toBeInTheDocument();
    expect(screen.queryByText(/restored/)).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Keep my versions as copies' }));
    expect(copy).toHaveBeenCalledOnce();
  });

  it('asks before many deletions are made again, naming them', async () => {
    const asked = { id: ID, owner: OWN, kind: '', revision: 3, data: { name: 'Router' }, deleted: true, ask: true };
    const nothing = () => undefined;
    const again = vi.fn();
    const leave = vi.fn();
    renderWithIntl(
      <KeptNoticeView
        items={[asked]}
        onRetry={nothing}
        onCopy={nothing}
        onDiscard={nothing}
        onDeleteAgain={again}
        onLeave={leave}
      />,
    );
    expect(screen.getByText('Router')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Delete them again' }));
    await user.click(screen.getByRole('button', { name: 'Keep them' }));
    expect(again).toHaveBeenCalledTimes(1);
    expect(leave).toHaveBeenCalledTimes(1);
  });
});
