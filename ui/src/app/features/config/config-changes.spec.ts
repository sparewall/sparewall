import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { MatSnackBar } from '@angular/material/snack-bar';
import { Observable, of } from 'rxjs';

import { ApiError } from '../../api/api.model';
import { ApiClient, CallFailed } from '../../api/api-client';
import { ConfigChanges } from './config-changes';

const preview = {
  generation: { id: 2 },
  changed: [],
  diff: ['~ networks.users.mtu = 1400'],
  warnings: ['networks.users.mtu: a small MTU fragments'],
  unchanged: false,
  confirm_seconds: 0,
};
const validated = {
  warnings: ['networks.users.mtu: a small MTU fragments'],
  issues: [
    {
      path: 'networks.users.mtu',
      pointer: '/networks/users/mtu',
      message: 'a small MTU fragments',
    },
  ],
};

function setup(closeWith: unknown, validate: () => Promise<unknown> = async () => validated) {
  const call = vi.fn((method: string, _p?: Record<string, unknown>): Promise<unknown> =>
    method === 'org.sparewall.Firewall.Validate' ? validate() : Promise.resolve(preview),
  );
  const open = vi.fn((): { afterClosed: () => Observable<unknown> } => ({
    afterClosed: () => of(closeWith),
  }));
  TestBed.configureTestingModule({
    providers: [
      { provide: ApiClient, useValue: { call } },
      { provide: MatDialog, useValue: { open } },
      { provide: MatSnackBar, useValue: { open: vi.fn() } },
    ],
  });
  return { changes: TestBed.inject(ConfigChanges), call, open };
}

const draft = { networks: {} } as never;

describe('ConfigChanges (#375)', () => {
  it('gives the review the warnings’ places, and keeps them when it is cancelled', async () => {
    const { changes, open } = setup(undefined);
    const r = await changes.review(draft, 1, undefined, true);
    const data = (open.mock.calls[0] as unknown[])[1] as { data: { places: unknown[] } };
    expect(data.data.places).toEqual([
      {
        text: 'networks.users.mtu: a small MTU fragments',
        pointer: '/networks/users/mtu',
        message: 'a small MTU fragments',
      },
    ]);
    expect(r).toEqual({
      applied: false,
      problems: [],
      issues: [],
      warnings: [{ pointer: '/networks/users/mtu', message: 'a small MTU fragments' }],
    });
  });

  it('ends with the place a warning was followed to', async () => {
    const { changes } = setup({ show: '/networks/users/mtu' });
    const r = await changes.review(draft, 1, undefined, true);
    expect(r).toMatchObject({ applied: false, show: '/networks/users/mtu' });
  });

  it('links nothing for a page that can’t show a place, or when Validate fails', async () => {
    const { changes, open } = setup(undefined, async () => {
      throw new Error('older node');
    });
    const r = await changes.review(draft, 1);
    const data = (open.mock.calls[0] as unknown[])[1] as { data: { places: unknown[] } };
    expect(data.data.places).toEqual([]);
    expect(r).toMatchObject({ applied: false, warnings: [] });
  });

  it('applies on this node alone with the peer down, once told to (#569)', async () => {
    const refusal = new CallFailed(503, {
      error: 'org.sparewall.Firewall.PeerUnreachable',
      parameters: { peer: 'fw2' },
      message: 'peer fw2 is unreachable',
    } as ApiError);
    for (const yes of [true, false]) {
      TestBed.resetTestingModule();
      const { changes, call, open } = setup(120);
      call.mockImplementation(async (method: string, p?: Record<string, unknown>) => {
        if (method === 'org.sparewall.Firewall.Validate') return validated;
        if (!p?.['dry_run'] && !p?.['allow_diverge']) throw refusal;
        return preview;
      });
      open.mockReturnValueOnce({ afterClosed: () => of(120) });
      open.mockReturnValueOnce({ afterClosed: () => of(yes) });
      const applying: boolean[] = [];
      const r = await changes.review(draft, 1, (now) => applying.push(now));
      const applies = call.mock.calls.filter(
        ([m, p]) => m === 'org.sparewall.Firewall.Apply' && !p?.['dry_run'],
      );
      expect(applies.map(([, p]) => p?.['allow_diverge'])).toEqual(
        yes ? [undefined, true] : [undefined],
      );
      // The page holds its edits while it asks, and after a no.
      expect(applying).toEqual(yes ? [true, false, true] : [true, false]);
      expect(r).toMatchObject(yes ? { applied: true } : { applied: false, problems: [] });
    }
  });
});
