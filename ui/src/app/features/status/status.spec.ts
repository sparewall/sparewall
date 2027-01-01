import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component, input, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Subject, of } from 'rxjs';

import { NodeEvents } from '../../core/node-events';
import { Session } from '../../core/session';
import { BackupCard } from './backup-card';
import { MetricsHistory } from './history';
import { Status, wallTime, withoutHint } from './status';

/** The history's own tests are in history.spec.ts. */
@Component({ selector: 'app-metrics-history', template: '' })
class NoHistory {}

/** The backup card's own tests are in backup-card.spec.ts. */
@Component({ selector: 'app-backup-card', template: '' })
class NoBackup {
  readonly check = input<unknown>();
}

const reply = (update: unknown, sync: Record<string, unknown> = {}) => ({
  node: 'fw1',
  role: 'MASTER',
  sync: { active: 3, desired_hash: 'h', applied_hash: 'h', peer: null, ...sync },
  links: {},
  vrrp: {},
  conntrack: {},
  services: {},
  tls: {},
  health: { level: 'ok', checks: [] },
  update,
});

async function render(r: object, role = 'admin') {
  const count = signal(0);
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      {
        provide: NodeEvents,
        useValue: { count, events$: new Subject(), connected: signal(true) },
      },
      {
        provide: Session,
        useValue: {
          login: () => 'a login',
          can: (w: string) =>
            w === 'viewer' || (w === 'operator' && role !== 'viewer') || role === 'admin',
        },
      },
    ],
  });
  TestBed.overrideComponent(Status, {
    remove: { imports: [MetricsHistory, BackupCard] },
    add: { imports: [NoHistory, NoBackup] },
  });
  const fixture = TestBed.createComponent(Status);
  TestBed.tick();
  const http = TestBed.inject(HttpTestingController);
  http.expectOne('/call/org.sparewall.Firewall.Status').flush(r);
  await fixture.whenStable();
  fixture.detectChanges();
  const el = fixture.nativeElement as HTMLElement;
  return { card: el.querySelector('[data-testid=update]'), count, http, fixture, el };
}

describe('Status, updates', () => {
  it('says a node is up to date, and where it looked (#389)', async () => {
    const { card } = await render(
      reply({
        enabled: true,
        running: '0.4.0',
        available: 'none',
        target: 'ghcr.io/sparewall/sparewall:stable',
        checked: '2026-11-29T09:29:07Z',
      }),
    );
    expect(card?.querySelector('mat-card-title')?.textContent).toContain('Up to date');
    expect(card?.textContent).toMatch(/Running 0\.4\.0\s+·\s+checked Nov 29, 2026/);
    expect(card?.textContent).toContain('From ghcr.io/sparewall/sparewall:stable');
    expect(card?.textContent).not.toContain('Upgrade');
  });

  it('says when update checks are off, and still offers a check', async () => {
    const { card } = await render(reply({ enabled: false, running: '0.4.0' }));
    expect(card?.textContent).toContain('Update checks are off');
    expect(card?.querySelector('mat-card-actions button')?.textContent).toContain('Check now');
  });

  it('checks now for a viewer, and says what the check found', async () => {
    const { card, http, fixture } = await render(
      reply({
        enabled: true,
        running: '0.4.0',
        available: 'none',
        checked: '2026-11-29T09:29:07Z',
      }),
      'viewer',
    );
    (card!.querySelector('mat-card-actions button') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(card?.textContent).toContain('Checking…');
    http.expectOne('/call/org.sparewall.Upgrade.Check').flush({
      booted: 'r@sha256:a',
      target: 'ghcr.io/sparewall/sparewall:stable',
      available: true,
      version: '0.4.1',
      running: '0.4.0',
    });
    await new Promise((r) => setTimeout(r));
    await fixture.whenStable();
    fixture.detectChanges();
    expect(card?.textContent).toContain(
      '0.4.1 is available on ghcr.io/sparewall/sparewall:stable.',
    );
  });

  it('names a newer version, its notes, and offers an admin the upgrade', async () => {
    const { card } = await render(
      reply({
        enabled: true,
        running: '0.4.0',
        available: 'newer',
        version: '0.4.1',
        checked: '2026-11-29T09:29:07Z',
      }),
    );
    expect(card?.textContent).toContain('0.4.1 is available');
    expect(card?.textContent).toContain('Running 0.4.0');
    expect(card?.querySelector('button')?.textContent).toContain('Upgrade');
    expect(card?.querySelector('a')?.getAttribute('href')).toBe(
      'https://github.com/sparewall/sparewall/releases/tag/v0.4.1',
    );
  });

  it('tells other roles that an admin can upgrade', async () => {
    const { card } = await render(
      reply({ enabled: true, running: '0.4.0', available: 'newer', version: '0.4.1' }),
      'viewer',
    );
    expect(card?.textContent).toContain('0.4.1 is available');
    const buttons = [...(card?.querySelectorAll('button') ?? [])].map((b) => b.textContent);
    expect(buttons.some((b) => b?.includes('Upgrade'))).toBe(false);
    expect(card?.textContent).toContain('An admin can upgrade from here.');
  });

  it('names a rebuild as one', async () => {
    const { card } = await render(
      reply({ enabled: true, running: '0.4.0', available: 'rebuild', version: '0.4.0' }),
    );
    expect(card?.textContent).toContain('A rebuild of 0.4.0 is available');
    expect(card?.textContent).toContain('rebuilt with newer base packages');
  });

  it('reports a failing check without alarm', async () => {
    const { card, el } = await render(
      reply({
        enabled: true,
        running: '0.4.0',
        available: 'none',
        error: 'skopeo inspect: no route to host',
      }),
    );
    expect(card?.textContent).toContain("Couldn't reach the registry.");
    const details = card!.querySelector<HTMLDetailsElement>('[data-testid=check-error]')!;
    expect(details.open).toBe(false);
    expect(details.textContent).toContain('skopeo inspect: no route to host');
    // Health stays as it is.
    expect(el.querySelector('.hero')?.className).toContain('ok');
  });

  it('says when a pair runs different images', async () => {
    const { card } = await render(
      reply(
        { enabled: true, running: '0.4.0', available: 'none' },
        {
          peer: 'fw2',
          peer_reachable: true,
          image: 'r@sha256:aaa',
          peer_image: 'r@sha256:bbb',
        },
      ),
    );
    expect(card?.textContent).toContain('This node and fw2 run different images.');
  });
});

describe('Status, IPv6', () => {
  it('shows no IPv6 card without IPv6', async () => {
    const { el } = await render(reply(undefined));
    expect(el.querySelector('.ipv6')).toBeNull();
  });

  it('shows the WAN prefix with its lifetimes, the route, and what the LAN advertises', async () => {
    const { el } = await render({
      ...reply(undefined),
      ipv6: {
        lan: { iface: 'lan0', mode: 'delegated', prefixes: ['2001:db8:100:1::/64'] },
        wan: {
          iface: 'wan0',
          mode: 'dhcpv6',
          addresses: [{ address: '2001:db8:ffff::100/128' }],
          delegated: [
            { address: '2001:db8:100::/56', preferred_seconds: 1800, valid_seconds: 5430 },
          ],
          default_gateway: 'fe80::1',
        },
      },
    });
    const text = el.querySelector('.ipv6')!.textContent!.replace(/\s+/g, ' ');
    expect(text).toContain('lan lan0, delegated');
    expect(text).toContain('Advertises 2001:db8:100:1::/64');
    expect(text).toContain('2001:db8:ffff::100/128');
    expect(text).toContain('Delegated 2001:db8:100::/56 (preferred 30m, valid 1h30m)');
    expect(text).toContain('Default route via fe80::1');
  });

  it('marks a missing route and an unadvertised network', async () => {
    const { el } = await render({
      ...reply(undefined),
      ipv6: {
        lan: { iface: 'lan0', mode: 'delegated', prefixes: [] },
        wan: { iface: 'wan0', mode: 'ra' },
      },
    });
    const missing = [...el.querySelectorAll('.ipv6 .missing')].map((e) => e.textContent!.trim());
    expect(missing).toEqual(['Advertises no prefix', 'No default route']);
  });
});

describe('Status, schedules (#331)', () => {
  it('shows no schedules card without schedules', async () => {
    const { el } = await render(reply(undefined));
    expect(el.querySelector('[data-testid="schedules"]')).toBeNull();
  });

  it('says whether each schedule is on, until when on the node, and its rules', async () => {
    const { el } = await render({
      ...reply(undefined),
      schedules: {
        bedtime: {
          on: true,
          until: '2026-12-08T07:00:00-06:00',
          rules: ['kids->wan:bedtime', 'kids->wan:late-ok'],
        },
        homework: { on: false, until: '2026-12-08T16:00:00-06:00', rules: ['kids->wan:games'] },
      },
    });
    const card = el.querySelector('[data-testid="schedules"]')!;
    const words = (e: Element) => e.textContent!.replace(/\s+/g, ' ').trim();
    const dts = [...card.querySelectorAll('dt')];
    expect(dts.map((d) => d.firstChild!.textContent!.trim())).toEqual(['bedtime', 'homework']);
    expect(dts.map((d) => words(d.querySelector('.on, .off')!))).toEqual(['on', 'off']);
    expect(dts.map((d) => words(d.querySelector('.detail')!))).toEqual([
      'until Tue 07:00',
      'until Tue 16:00',
    ]);
    // The whole line, as read: a space between the state and "until"
    // (#492: Angular drops whitespace-only text between elements).
    expect(dts.map((d) => words(d))).toEqual([
      'bedtime on until Tue 07:00',
      'homework off until Tue 16:00',
    ]);
    expect([...card.querySelectorAll('dd')].map(words)).toEqual([
      'kids->wan:bedtime, kids->wan:late-ok',
      'kids->wan:games',
    ]);
  });

  it('reads the time as the node has it, whatever the browser zone', () => {
    expect(wallTime('2026-12-13T23:30:00+13:00')).toBe('Sun 23:30');
    expect(wallTime(null)).toBe('further notice');
  });
});

describe('Status, acknowledging a check (#314)', () => {
  const degraded = {
    ...reply({ enabled: false }),
    health: {
      level: 'degraded',
      checks: [
        {
          name: 'selinux',
          level: 'degraded',
          message:
            '21 denials for the coordinator, the last at 2026-11-27T10:00:00Z: avc denied; acknowledge with: sparewall health ack selinux',
        },
        { name: 'dns-tls', level: 'degraded', message: 'no forwarder answers over TLS' },
        { name: 'applied', level: 'ok', message: 'generation 3' },
      ],
    },
  };

  const ackButtons = (el: HTMLElement) =>
    [...el.querySelectorAll('.checks li')].filter((li) =>
      [...li.querySelectorAll('button')].some((b) => b.textContent?.includes('Acknowledge')),
    );

  it('offers an admin Acknowledge on a check that waits for it, and on no other', async () => {
    const { el } = await render(degraded);
    const offered = ackButtons(el);
    expect(offered.length).toBe(1);
    expect(offered[0].textContent).toContain('selinux');
  });

  it('offers it to no operator or viewer', async () => {
    for (const role of ['operator', 'viewer']) {
      TestBed.resetTestingModule();
      const { el } = await render(degraded, role);
      expect(ackButtons(el), role).toEqual([]);
    }
  });

  it('shows what is acknowledged, then acknowledges it', async () => {
    const { el, fixture, http } = await render(degraded);
    const calls: unknown[] = [];
    let shown = '';
    // The dialog confirms at once, and the API records the call.
    Object.assign(fixture.componentInstance, {
      api: { call: async (m: string, p: unknown) => (calls.push([m, p]), {}) },
      dialog: {
        open: (_c: unknown, o: { data: { text: string } }) => {
          shown = o.data.text;
          return { afterClosed: () => of(true) };
        },
      },
      snack: { open: () => undefined },
    });
    ackButtons(el)[0].querySelector('button')!.click();
    // The acknowledgement reads the status again.
    for (let i = 0; i < 10 && !calls.length; i++) await new Promise((r) => setTimeout(r));
    TestBed.tick();
    http.expectOne('/call/org.sparewall.Firewall.Status').flush(degraded);
    await fixture.whenStable();
    expect(shown).toContain('21 denials for the coordinator');
    expect(shown).not.toContain('sparewall health ack');
    expect(calls).toEqual([['org.sparewall.Firewall.AckHealth', { name: 'selinux' }]]);
  });
});

describe('withoutHint', () => {
  it('drops either wording of the CLI hint', () => {
    expect(
      withoutHint('21 denials, the last at t: avc; acknowledge with: sparewall health ack selinux'),
    ).toBe('21 denials, the last at t: avc');
    expect(
      withoutHint(
        'the scheduled upgrade at t failed: x; scheduled upgrades wait until acknowledged with: sparewall health ack upgrade',
      ),
    ).toBe('the scheduled upgrade at t failed: x; scheduled upgrades wait until acknowledged');
  });
});

describe('Status, layout (#401)', () => {
  const links = (n: number) =>
    Object.fromEntries(Array.from({ length: n }, (_, i) => [`l${i}`, 'up']));

  it("gives a pair's many links two columns, and a single node's few one", async () => {
    const many = await render({ ...reply(undefined), links: links(10) });
    expect(many.el.querySelector('[data-testid=links]')!.classList).toContain('wide');
    TestBed.resetTestingModule();
    const few = await render({ ...reply(undefined), links: links(6) });
    expect(few.el.querySelector('[data-testid=links]')!.classList).not.toContain('wide');
  });

  it('puts the short Connections card before Links', async () => {
    const { el } = await render({
      ...reply(undefined),
      links: links(3),
      conntrack: { count: 10, max: 100 },
    });
    const titles = [...el.querySelectorAll('mat-card-title')].map((t) => t.textContent?.trim());
    expect(titles.indexOf('Connections')).toBeLessThan(titles.indexOf('Links'));
  });
});

describe('Status, checks (#553)', () => {
  const check = (name: string, level: string) => ({ name, level, message: `${name} message` });
  const names = (el: HTMLElement, id: string) =>
    [...el.querySelectorAll(`[data-testid=${id}] li strong`)].map((s) => s.textContent);

  it('puts failed checks first, then degraded, and folds the rest', async () => {
    const { el } = await render({
      ...reply(undefined),
      health: {
        level: 'failed',
        checks: [
          check('applied', 'ok'),
          check('ntp-nts', 'degraded'),
          check('links', 'failed'),
          check('dns', 'ok'),
          check('selinux', 'degraded'),
          check('nft', 'failed'),
        ],
      },
    });
    expect(names(el, 'problems')).toEqual(['links', 'nft', 'ntp-nts', 'selinux']);
    expect(names(el, 'passing')).toEqual(['applied', 'dns']);
    const passing = el.querySelector<HTMLDetailsElement>('[data-testid=passing]')!;
    expect(passing.open).toBe(false);
    expect(passing.querySelector('summary')!.textContent).toBe('2 checks pass');
    expect(el.querySelector('.hero')!.textContent).toContain('links, nft, ntp-nts, selinux.');
  });

  it("says the pair's sync state in the Pair card only", async () => {
    const { el } = await render(
      reply(undefined, { state: 'peer-behind', peer: 'fw2', peer_reachable: true, peer_active: 2 }),
    );
    const cards = [...el.querySelectorAll('mat-card')].filter((c) =>
      c.textContent!.includes('peer-behind'),
    );
    expect(cards.map((c) => c.getAttribute('data-testid'))).toEqual(['pair']);
  });
});

describe("Status, the peer's health (#554)", () => {
  const peer = { state: 'in-sync', peer: 'fw2', peer_reachable: true };

  it('shows both nodes, and an unwell peer first thing', async () => {
    const { el } = await render(
      reply(undefined, { ...peer, peer_level: 'degraded', peer_role: 'BACKUP' }),
    );
    const ours = el.querySelector('[data-testid=health]')!;
    expect(ours.classList).toContain('ok');
    expect(ours.textContent).toContain('fw1 · MASTER');
    const theirs = el.querySelector('[data-testid=peer-health]')!;
    expect(theirs.classList).toContain('degraded');
    expect(theirs.textContent).toContain('fw2 · BACKUP');
    expect(theirs.textContent).toContain("see fw2's own Status page");
  });

  it.each([
    ["can't be reached", { peer_reachable: false, peer_level: 'ok' }, "fw2 doesn't answer."],
    ["can't say yet", { peer_level: null }, "fw2 can't say yet"],
  ])('is not known from a peer that %s', async (_, over, text) => {
    const { el } = await render(reply(undefined, { ...peer, ...over }));
    const theirs = el.querySelector('[data-testid=peer-health]')!;
    expect(theirs.classList).toContain('old');
    expect(theirs.textContent).toContain('Health not known');
    expect(theirs.textContent).toContain(text);
    expect(theirs.textContent).not.toContain('Healthy');
  });

  it('shows one node without a peer', async () => {
    const { el } = await render(reply(undefined));
    expect(el.querySelectorAll('.hero')).toHaveLength(1);
  });
});

describe('Status, links (#551)', () => {
  it('tells up, down and no carrier state apart, and leaves out lo', async () => {
    const { el } = await render({
      ...reply(undefined),
      links: {
        admin0: 'up',
        guests0: 'down',
        lan0: 'lowerlayerdown',
        lo: 'unknown',
        swsync: 'unknown',
      },
    });
    const chips = [...el.querySelectorAll('[data-testid=links] mat-chip')].map((c) => [
      c.textContent!.trim(),
      ['up', 'down', 'none'].filter((k) => c.classList.contains(k)).join(),
    ]);
    expect(chips).toEqual([
      ['admin0: up', 'up'],
      ['guests0: down', 'down'],
      ['lan0: lowerlayerdown', 'down'],
      ['swsync: no carrier state', 'none'],
    ]);
  });
});
