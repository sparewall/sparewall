import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { Router, provideRouter } from '@angular/router';
import { Subject } from 'rxjs';

import openapi from '../../../../../docs/api/openapi.json';
import { NodeEvents } from '../../core/node-events';
import { Session } from '../../core/session';
import { ConfigChanges } from '../config/config-changes';
import { Devices } from './devices';

const doc = {
  config: { schema: 9, devices: { tv: { mac: ['aa:bb:cc:dd:ee:01'] } } },
  generation: {
    id: 4,
    applied: '',
    author: '',
    confirmed: true,
    hash: '',
    schema: 9,
    summary: [],
  },
};

function setup(operator = true, tv: Record<string, unknown> = {}) {
  const review = vi.fn().mockResolvedValue({ applied: false, problems: [], issues: [] });
  const closed = new Subject<unknown>();
  const open = vi.fn(() => ({ afterClosed: () => closed }));
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      { provide: NodeEvents, useValue: { count: signal(0) } },
      { provide: ConfigChanges, useValue: { review } },
      { provide: MatDialog, useValue: { open } },
      { provide: Session, useValue: { can: () => operator } },
      provideRouter([]),
    ],
  });
  vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
  const http = TestBed.inject(HttpTestingController);
  const fixture = TestBed.createComponent(Devices);
  fixture.detectChanges();
  const serve = async () => {
    http.match('/openapi.json').forEach((r) => r.flush(openapi));
    http.match('/call/org.sparewall.Firewall.GetConfig').forEach((r) => r.flush(doc));
    http.match('/call/org.sparewall.Diagnostics.Devices').forEach((r) =>
      r.flush({
        devices: [
          {
            name: 'tv',
            macs: ['aa:bb:cc:dd:ee:01'],
            fixed: [],
            learned: ['192.0.2.20', '2001:db8::20'],
            full: true,
            ...tv,
          },
        ],
      }),
    );
    http.match('/call/org.sparewall.Diagnostics.Discovered').forEach((r) =>
      r.flush({
        devices: [
          {
            mac: 'aa:bb:cc:dd:ee:01',
            device: 'tv',
            hostname: 'tv',
            ipv4: ['192.0.2.20'],
            ipv6: [],
            sources: ['lease'],
          },
          {
            mac: 'aa:bb:cc:dd:ee:02',
            hostname: 'Kids-iPad',
            network: 'lan',
            ipv4: ['192.0.2.21'],
            ipv6: [],
            sources: ['lease', 'neighbour'],
          },
          {
            mac: 'aa:bb:cc:dd:ee:03',
            hostname: 'TV',
            ipv4: [],
            ipv6: ['2001:db8::30'],
            sources: ['neighbour'],
          },
        ],
      }),
    );
    for (let i = 0; i < 5; i++) {
      await fixture.whenStable();
      fixture.detectChanges();
    }
  };
  const text = (id: string) =>
    (fixture.nativeElement as HTMLElement).querySelector(`[data-testid="${id}"]`)?.textContent ??
    '';
  const button = (label: string) =>
    [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].find(
      (b) => b.getAttribute('aria-label') === label || b.textContent?.trim() === label,
    ) as HTMLButtonElement | undefined;
  return { fixture, http, serve, closed, open, review, text, button };
}

describe('Devices', () => {
  it('shows devices with what they are matched by, and what the node sees', async () => {
    const t = setup();
    await t.serve();
    const devices = t.text('devices');
    expect(devices).toContain('aa:bb:cc:dd:ee:01');
    expect(devices).toContain('2001:db8::20');
    expect(devices).toContain('full');
    const seen = t.text('discovered');
    // Unnamed first; a named one says its device.
    expect(seen.indexOf('Kids-iPad')).toBeLessThan(seen.indexOf('aa:bb:cc:dd:ee:01'));
    // A MAC under an existing device's hostname: a changed MAC?
    expect(t.button('Add to tv')).toBeTruthy();
  });

  it('adds a discovered device through the dialog, then reviews it on its base', async () => {
    const t = setup();
    await t.serve();
    t.button('Add aa:bb:cc:dd:ee:02')!.click();
    await t.fixture.whenStable();
    const data = (t.open.mock.calls[0] as unknown[])[1] as { data: Record<string, unknown> };
    expect(data.data['suggested']).toBe('kids-ipad');
    expect(data.data['device']).toEqual({ mac: ['aa:bb:cc:dd:ee:02'] });
    expect(data.data['taken']).toEqual(['tv']);
    t.closed.next({ name: 'kids-ipad', device: { mac: ['aa:bb:cc:dd:ee:02'] } });
    t.closed.complete();
    for (let i = 0; i < 3; i++) {
      await t.fixture.whenStable();
      t.fixture.detectChanges();
    }
    expect(t.text('devices')).toContain('kids-ipad');
    expect(t.text('discovered')).not.toContain('Add aa:bb:cc:dd:ee:02');
    t.button('Review and apply')!.click();
    await t.fixture.whenStable();
    const [draft, base] = t.review.mock.calls[0];
    expect(draft.devices).toEqual({
      tv: { mac: ['aa:bb:cc:dd:ee:01'] },
      'kids-ipad': { mac: ['aa:bb:cc:dd:ee:02'] },
    });
    expect(base).toBe(4);
  });

  it('adds a changed MAC to the device it was', async () => {
    const t = setup();
    await t.serve();
    t.button('Add to tv')!.click();
    t.fixture.detectChanges();
    t.button('Review and apply')!.click();
    await t.fixture.whenStable();
    expect(t.review.mock.calls[0][0].devices.tv.mac).toEqual([
      'aa:bb:cc:dd:ee:01',
      'aa:bb:cc:dd:ee:03',
    ]);
  });

  it('offers Add again for a device removed in the draft', async () => {
    const t = setup();
    await t.serve();
    expect(t.button('Add aa:bb:cc:dd:ee:01')).toBeUndefined();
    t.button('Edit tv')!.click();
    await t.fixture.whenStable();
    t.closed.next({ remove: true });
    t.closed.complete();
    for (let i = 0; i < 3; i++) {
      await t.fixture.whenStable();
      t.fixture.detectChanges();
    }
    expect(t.button('Add aa:bb:cc:dd:ee:01')).toBeTruthy();
  });

  it('offers no edits to a viewer', async () => {
    const t = setup(false);
    await t.serve();
    expect(t.button('Review and apply')).toBeUndefined();
    expect(t.button('Add aa:bb:cc:dd:ee:02')).toBeUndefined();
    expect(t.button('Show tv')).toBeTruthy();
  });

  it('shows no caps column without a capped device', async () => {
    const t = setup();
    await t.serve();
    expect(t.text('devices')).not.toContain('Cap');
    expect(t.fixture.nativeElement.querySelector('meter')).toBeNull();
  });

  it("shows a capped device's rate against its cap, and reads it again", async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const t = setup(true, { cap_down: 20_000_000, cap_up: 5_000_000, rate_down: 1_200_000 });
      await t.serve();
      expect(t.text('cap-down')).toContain('1.2 Mbit/s of 20 Mbit/s');
      expect(t.text('cap-up')).toContain('cap 5 Mbit/s, not measured yet');
      const meter = t.fixture.nativeElement.querySelector(
        '[data-testid=cap-down] meter',
      ) as HTMLMeterElement;
      expect(meter.max).toBe(20_000_000);
      expect(meter.value).toBe(1_200_000);
      expect(meter.getAttribute('aria-label')).toBe('tv, Down, use of its cap');
      vi.advanceTimersByTime(10_000);
      const again = t.http.expectOne('/call/org.sparewall.Diagnostics.Devices');
      again.flush({
        devices: [
          {
            name: 'tv',
            macs: [],
            fixed: [],
            learned: [],
            full: false,
            cap_down: 20_000_000,
            cap_up: 5_000_000,
            rate_down: 19_000_000,
            rate_up: 64_000,
          },
        ],
      });
      for (let i = 0; i < 3; i++) {
        await t.fixture.whenStable();
        t.fixture.detectChanges();
      }
      expect(t.text('cap-down')).toContain('19 Mbit/s of 20 Mbit/s');
      expect(t.text('cap-up')).toContain('64 kbit/s of 5 Mbit/s');
      // Only the states: what the node sees isn't read again.
      t.http.expectNone('/call/org.sparewall.Diagnostics.Discovered');
    } finally {
      vi.useRealTimers();
    }
  });
});
