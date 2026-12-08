import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { MatSnackBar } from '@angular/material/snack-bar';

import { ApiClient } from '../../api/api-client';
import { Session } from '../../core/session';
import { ConfigChanges } from '../config/config-changes';
import { Vpn, VpnPeerRow } from './vpn';

const doc = {
  config: {
    schema: 1,
    vpn: {
      ra: {
        listen_port: 51820,
        peers: {
          alice: { public_key: 'k', addresses: ['10.99.0.10/32'] },
          bob: { public_key: 'k', addresses: ['10.99.0.11/32'], preshared_key: 'secret:psk-bob' },
        },
      },
    },
  },
  generation: { id: 7, applied: '', author: '', confirmed: true, hash: '', schema: 1, summary: [] },
};

/** The page with its configuration served, and the calls it makes. */
async function page(applied: boolean) {
  const calls: [string, Record<string, unknown>][] = [];
  const review = vi.fn(async () =>
    applied ? { applied: true } : { applied: false, problems: [], issues: [] },
  );
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      {
        provide: ApiClient,
        useValue: {
          call: async (m: string, p: Record<string, unknown>) => {
            calls.push([m, p]);
            return m === 'org.sparewall.Secrets.List'
              ? { secrets: [{ name: 'psk-ra-alice' }] }
              : { secret: { name: p['name'], version: 1 } };
          },
        },
      },
      { provide: ConfigChanges, useValue: { review } },
      { provide: MatSnackBar, useValue: { open: vi.fn() } },
      { provide: Session, useValue: { can: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(Vpn);
  TestBed.tick();
  const http = TestBed.inject(HttpTestingController);
  http.match('/call/org.sparewall.Firewall.GetConfig').forEach((r) => r.flush(doc));
  await fixture.whenStable();
  const vpn = fixture.componentInstance as unknown as {
    rows(): VpnPeerRow[];
    addPsk(r: VpnPeerRow): Promise<void>;
  };
  return { fixture, vpn, calls, review, http };
}

describe('Vpn: adding a preshared key (#498)', () => {
  it('shows which peers have none, and offers one for those only', async () => {
    const { fixture } = await page(true);
    const text = fixture.nativeElement.textContent as string;
    expect(text).toContain('X25519 alone');
    const offers = [...fixture.nativeElement.querySelectorAll('button')].filter((b: Element) =>
      b.textContent?.includes('Add a preshared key'),
    );
    expect(offers.length).toBe(1);
  });

  it('stores a new key under a free name and applies the change that references it', async () => {
    const { vpn, calls, review } = await page(true);
    await vpn.addPsk(vpn.rows().find((r) => r.peer === 'alice')!);
    const set = calls.find(([m]) => m === 'org.sparewall.Secrets.Set')![1];
    expect(set['name']).toBe('psk-ra-alice-2');
    expect(set['cluster']).toBe(true);
    expect(atob(set['value'] as string).length).toBe(32);
    const [draft, base] = review.mock.calls[0] as unknown as [typeof doc.config, number];
    expect(base).toBe(7);
    expect(draft.vpn.ra.peers.alice).toMatchObject({ preshared_key: 'secret:psk-ra-alice-2' });
    expect(calls.some(([m]) => m === 'org.sparewall.Secrets.Delete')).toBe(false);
  });

  it('removes the key again when the change is not applied', async () => {
    const { vpn, calls } = await page(false);
    await vpn.addPsk(vpn.rows().find((r) => r.peer === 'alice')!);
    expect(calls.at(-1)).toEqual(['org.sparewall.Secrets.Delete', { name: 'psk-ra-alice-2' }]);
  });
});
