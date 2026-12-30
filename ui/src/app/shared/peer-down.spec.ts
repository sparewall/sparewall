import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { of } from 'rxjs';

import { ApiError } from '../api/api.model';
import { CallFailed } from '../api/api-client';
import { ConfirmData } from './confirm-dialog';
import { PeerDown } from './peer-down';

const unreachable = () =>
  new CallFailed(503, {
    error: 'org.sparewall.Firewall.PeerUnreachable',
    parameters: { peer: 'fw2' },
    message: 'peer fw2 is unreachable',
  } as ApiError);

function setup(answer: boolean | undefined) {
  const open = vi.fn((_c: unknown, _o: { data: ConfirmData }) => ({
    afterClosed: () => of(answer),
  }));
  TestBed.configureTestingModule({ providers: [{ provide: MatDialog, useValue: { open } }] });
  return { peerDown: TestBed.inject(PeerDown), open };
}

/** A change the node refuses for want of its peer, unless told to go alone. */
const refusedOnce = () =>
  vi.fn(async (alone: { allow_diverge?: true }) => {
    if (!alone.allow_diverge) throw unreachable();
    return 'done';
  });

describe('PeerDown (#569)', () => {
  it('asks nothing while the node takes the change', async () => {
    const { peerDown, open } = setup(true);
    expect(await peerDown.ask(async () => 'done')).toBe('done');
    expect(open).not.toHaveBeenCalled();
  });

  it('changes this node alone once told to', async () => {
    const { peerDown, open } = setup(true);
    const change = refusedOnce();
    expect(await peerDown.ask(change)).toBe('done');
    expect(open.mock.calls[0][1].data.title).toContain("fw2 can't be reached");
    expect(change.mock.calls).toEqual([[{}], [{ allow_diverge: true }]]);
  });

  it('changes nothing when declined', async () => {
    const { peerDown } = setup(undefined);
    const change = refusedOnce();
    expect(await peerDown.ask(change)).toBeUndefined();
    expect(change.mock.calls).toEqual([[{}]]);
  });

  it('passes on any other refusal', async () => {
    const { peerDown, open } = setup(true);
    const other = new CallFailed(409);
    await expect(
      peerDown.ask(async () => {
        throw other;
      }),
    ).rejects.toBe(other);
    expect(open).not.toHaveBeenCalled();
  });
});
