import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { of } from 'rxjs';

import { ApiClient } from '../../api/api-client';
import { SyncState } from '../../api/status.model';
import { Session } from '../../core/session';
import { PairCard, failoverBlocked } from './pair-card';

const sync = (over: Partial<SyncState> = {}): SyncState => ({
  active: 7,
  confirmed: 7,
  pending: null,
  desired_hash: 'h',
  applied_hash: 'h',
  state: 'in-sync',
  peer: 'fw2',
  peer_reachable: true,
  peer_active: 7,
  peer_desired_hash: 'h',
  peer_applied_hash: 'h',
  image: null,
  peer_image: null,
  peer_version: null,
  peer_health: 'ok',
  peer_level: 'ok',
  peer_role: 'BACKUP',
  sync_public_key: null,
  last_error: null,
  last_apply_ms: null,
  ...over,
});

describe('failoverBlocked', () => {
  it('says why the node would refuse, as failover.rs does', () => {
    expect(failoverBlocked('MASTER', sync())).toBeNull();
    expect(failoverBlocked('BACKUP', sync())).toContain('Only the master');
    expect(failoverBlocked('MASTER', sync({ peer_reachable: false }))).toContain(
      "fw2 can't be reached",
    );
    expect(failoverBlocked('MASTER', sync({ state: 'diverged' }))).toContain(
      "isn't in sync (diverged)",
    );
    expect(failoverBlocked('MASTER', sync({ peer: null }))).toContain('no peer');
    // Held: both nodes in FAULT.
    expect(failoverBlocked('FAULT', sync())).toContain('the pair is held (cluster.hold)');
  });
});

describe('PairCard (#313)', () => {
  async function render(y: SyncState | undefined, role = 'MASTER', who = 'operator') {
    const calls: unknown[] = [];
    let asked = '';
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [
        {
          provide: ApiClient,
          useValue: {
            call: async (m: string, p: unknown) => {
              calls.push([m, p]);
              return m.endsWith('Failover')
                ? { master: 'fw2', message: 'fw2 holds the gateway addresses' }
                : { generation: { id: 9 } };
            },
          },
        },
        {
          provide: MatDialog,
          useValue: {
            open: (_c: unknown, o: { data: { text: string } }) => {
              asked = o.data.text;
              return { afterClosed: () => of(true) };
            },
          },
        },
        {
          provide: Session,
          useValue: {
            can: (w: string) =>
              w === 'viewer' || (w === 'operator' && who !== 'viewer') || w === who,
          },
        },
      ],
    });
    const fixture = TestBed.createComponent(PairCard);
    fixture.componentRef.setInput('sync', y);
    fixture.componentRef.setInput('node', 'fw1');
    fixture.componentRef.setInput('role', role);
    fixture.componentRef.setInput('version', '0.10.0');
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const button = (text: string) =>
      [...el.querySelectorAll('button')].find((b) => b.textContent?.includes(text)) as
        HTMLButtonElement | undefined;
    const click = async (text: string) => {
      button(text)!.click();
      await fixture.whenStable();
      fixture.detectChanges();
    };
    return { el, calls, button, click, asked: () => asked };
  }

  it('says where each node is, in one sentence (#401)', async () => {
    const text = async (y: SyncState) =>
      (await render(y)).el.querySelector('mat-card-content p')?.textContent?.trim();
    expect(await text(sync())).toBe('In sync, at generation 7.');
    expect(await text(sync({ state: 'behind', peer_active: 8 }))).toBe(
      'Sync: behind, at generation 7 here and 8 on fw2.',
    );
  });

  it('says which release each node runs (#389)', async () => {
    const versions = async (y: SyncState) => {
      const fixture = (await render(y)).el;
      return fixture.querySelector('[data-testid=versions]')?.textContent?.trim();
    };
    expect(await versions(sync({ peer_version: '0.10.0' }))).toBe('Both nodes run 0.10.0.');
    expect(await versions(sync({ peer_version: '0.9.0' }))).toBe(
      'This node runs 0.10.0, and fw2 runs 0.9.0.',
    );
    expect(await versions(sync())).toBe(
      "This node runs 0.10.0. fw2 doesn't say which release it runs.",
    );
  });

  it('shows nothing on a standalone node', async () => {
    const { el } = await render(sync({ peer: null }));
    expect(el.querySelector('[data-testid=pair]')).toBeNull();
  });

  it('lets an operator hand the gateway to the peer, and says what happened', async () => {
    const { el, calls, button, click, asked } = await render(sync());
    expect(button('Hand the gateway to fw2')!.disabled).toBe(false);
    await click('Hand the gateway to fw2');
    expect(asked()).toContain('fw2 takes the gateway addresses');
    expect(calls).toEqual([['org.sparewall.Cluster.Failover', { to: 'fw2' }]]);
    expect(el.textContent).toContain('fw2 holds the gateway addresses');
  });

  it('hands over to a degraded peer only after saying so (#569)', async () => {
    const { el, calls, click, asked } = await render(sync({ peer_health: 'degraded' }));
    expect(el.textContent).toContain("fw2's health is degraded");
    await click('Hand the gateway to fw2');
    expect(asked()).toContain("fw2's health is degraded");
    expect(calls).toEqual([
      ['org.sparewall.Cluster.Failover', { to: 'fw2', allow_degraded: true }],
    ]);
  });

  it('disables failover to a peer that failed, or cannot say yet', async () => {
    for (const [peer_health, why] of [
      ['failed', "fw2's health is failed."],
      [null, "fw2 can't say yet"],
    ] as const) {
      const { el, button } = await render(sync({ peer_health }));
      expect(button('Hand the gateway')!.disabled).toBe(true);
      expect(el.textContent).toContain(why);
      TestBed.resetTestingModule();
    }
  });

  it('disables failover on a held pair, saying so', async () => {
    const { el, button } = await render(sync(), 'FAULT');
    expect(button('Hand the gateway')!.disabled).toBe(true);
    expect(el.textContent).toContain('the pair is held (cluster.hold)');
  });

  it('disables failover, saying why, where the node would refuse it', async () => {
    const { el, button } = await render(sync(), 'BACKUP');
    expect(button('Hand the gateway')!.disabled).toBe(true);
    expect(el.textContent).toContain('Only the master hands the gateway over');
  });

  it('offers sync only to a diverged pair, either way, and runs it', async () => {
    let r = await render(sync());
    expect(r.button("Take fw2's")).toBeUndefined();
    r = await render(sync({ state: 'diverged', peer_active: 6 }), 'MASTER', 'admin');
    expect(r.button("Keep this node's (generation 7)")).toBeDefined();
    await r.click("Take fw2's (generation 6)");
    expect(r.asked()).toContain(
      "fw1 runs fw2's configuration (generation 6) in place of its own (generation 7)",
    );
    expect(r.calls).toEqual([['org.sparewall.Firewall.Sync', { from_node: 'fw2' }]]);
    expect(r.el.textContent).toContain("Both nodes run fw2's configuration: generation 9 here.");
  });

  it("leaves keeping this node's to an admin, and says where an operator can", async () => {
    const r = await render(sync({ state: 'diverged', peer_active: 6 }));
    expect(r.button("Take fw2's")).toBeDefined();
    expect(r.button("Keep this node's")).toBeUndefined();
    expect(r.el.textContent).toContain("take it on fw2's Status page");
  });

  it('offers a viewer neither', async () => {
    const { el } = await render(sync({ state: 'diverged' }), 'MASTER', 'viewer');
    expect(el.querySelector('[data-testid=pair]')).not.toBeNull();
    expect(el.querySelectorAll('button').length).toBe(0);
  });
});
