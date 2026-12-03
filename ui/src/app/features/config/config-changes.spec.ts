import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { MatSnackBar } from '@angular/material/snack-bar';
import { of } from 'rxjs';

import { ApiClient } from '../../api/api-client';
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
  const call = vi.fn((method: string) =>
    method === 'org.sparewall.Firewall.Validate' ? validate() : Promise.resolve(preview),
  );
  const open = vi.fn(() => ({ afterClosed: () => of(closeWith) }));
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
});
