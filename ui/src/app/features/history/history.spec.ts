import { signal } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideNoopAnimations } from '@angular/platform-browser/animations';

import { ApiClient } from '../../api/api-client';
import { NodeEvents } from '../../core/node-events';
import { Session } from '../../core/session';
import { PeerDown } from '../../shared/peer-down';
import { History } from './history';

const generation = (id: number, confirmed: boolean, reverted?: boolean) => ({
  id,
  hash: `h${id}`,
  base: id - 1,
  schema: 14,
  author: 'admin',
  applied: '2026-12-31T10:00:00Z',
  confirmed,
  reverted,
  summary: [],
});

async function rows(reply: unknown): Promise<string[]> {
  TestBed.configureTestingModule({
    providers: [
      provideNoopAnimations(),
      provideHttpClient(),
      provideHttpClientTesting(),
      { provide: ApiClient, useValue: {} },
      { provide: NodeEvents, useValue: { count: signal(0) } },
      { provide: PeerDown, useValue: {} },
      { provide: Session, useValue: { can: () => true } },
    ],
  });
  const f = TestBed.createComponent(History);
  f.detectChanges();
  TestBed.tick();
  TestBed.inject(HttpTestingController)
    .expectOne('/call/org.sparewall.Firewall.History')
    .flush(reply as object);
  await f.whenStable();
  f.detectChanges();
  return [...f.nativeElement.querySelectorAll('tr[mat-row]')].map((r: HTMLElement) =>
    (r.textContent ?? '').replace(/\s+/g, ' '),
  );
}

describe('History', () => {
  it('tells a reverted change from the running one and one that waits', async () => {
    const [discarded, running, older] = await rows({
      active: 3,
      generations: [generation(4, false, true), generation(3, true, false), generation(2, true)],
    });
    expect(discarded).toContain('Reverted');
    expect(discarded).not.toContain('hourglass_top');
    // One can go back to it, but not to what runs already.
    expect(discarded).toContain('Roll back');
    expect(running).toContain('Running');
    expect(running).not.toContain('Roll back');
    expect(older).not.toContain('Reverted');
    expect(older).toContain('Roll back');
  });

  it('shows a change that waits, and takes the newest as running on an older node', async () => {
    const [waits, before] = await rows({
      generations: [generation(4, false), generation(3, true)],
    });
    expect(waits).toContain('hourglass_top');
    expect(waits).not.toContain('Roll back');
    expect(before).toContain('Roll back');
  });
});
