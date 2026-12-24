import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { NodeEvents } from './node-events';
import { NodeStatus, REFRESH_MS } from './node-status';
import { Session } from './session';

const URL = '/call/org.sparewall.Firewall.Status';
const reply = (level: string) => ({
  node: 'fw1',
  role: 'MASTER',
  sync: { peer: null },
  health: { level, checks: [] },
});

describe('NodeStatus (#552)', () => {
  let visible: DocumentVisibilityState;
  // The sign-in: a new object each time.
  const login = signal<object | undefined>({});
  const count = signal(0);

  beforeEach(() => {
    vi.useFakeTimers();
    visible = 'visible';
    login.set({});
    count.set(0);
    vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visible);
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: NodeEvents, useValue: { count } },
        { provide: Session, useValue: { can: () => login() !== undefined, login } },
      ],
    });
  });

  afterEach(() => {
    TestBed.resetTestingModule();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  async function setup() {
    const s = TestBed.inject(NodeStatus);
    const http = TestBed.inject(HttpTestingController);
    const settle = async (ms = 0) => {
      TestBed.tick();
      await vi.advanceTimersByTimeAsync(ms);
      TestBed.tick();
    };
    const answer = async (level: string) => {
      http.expectOne(URL).flush(reply(level));
      await settle();
    };
    await settle();
    await answer('ok');
    expect(s.level()).toBe('ok');
    return { s, http, settle, answer };
  }

  it('sees a check fail without an event, within a minute', async () => {
    const { s, settle, answer } = await setup();
    await settle(REFRESH_MS);
    // What it showed stays while the next reply is on its way.
    expect(s.level()).toBe('ok');
    await answer('failed');
    expect(s.level()).toBe('failed');
    expect(s.oldSince()).toBeUndefined();
  });

  it('still reads it again on an event', async () => {
    const { s, settle, answer } = await setup();
    count.set(1);
    await settle();
    await answer('degraded');
    expect(s.level()).toBe('degraded');
  });

  it("keeps the last reply when the node doesn't answer, and says how old it is", async () => {
    const { s, http, settle, answer } = await setup();
    const at = Date.now();
    for (let i = 0; i < 2; i++) {
      await settle(REFRESH_MS);
      http.expectOne(URL).error(new ProgressEvent('error'));
      await settle();
    }
    expect(s.node()).toBe('fw1');
    expect(s.level()).toBeUndefined();
    expect(s.oldSince()).toBe(at);
    expect(s.unreadable()).toBe(false);
    await settle(REFRESH_MS);
    await answer('ok');
    expect(s.level()).toBe('ok');
    expect(s.oldSince()).toBeUndefined();
  });

  it('waits while the page is hidden, and reads at once when it shows again', async () => {
    const { s, http, settle, answer } = await setup();
    visible = 'hidden';
    await settle(10 * REFRESH_MS);
    http.expectNone(URL);
    visible = 'visible';
    document.dispatchEvent(new Event('visibilitychange'));
    await settle();
    expect(s.level()).toBeUndefined();
    await answer('ok');
    expect(s.level()).toBe('ok');
  });

  it('forgets the status when the session ends', async () => {
    const { s, settle } = await setup();
    login.set(undefined);
    await settle();
    expect(s.current()).toBeUndefined();
  });

  it("never shows one user's status to the next, read in between or not", async () => {
    const { s, http, answer, settle } = await setup();
    login.set({});
    expect(s.current()).toBeUndefined();
    await settle();
    // The same role, and still a new read.
    await answer('degraded');
    login.set(undefined);
    login.set({});
    expect(s.current()).toBeUndefined();
    await settle();
    http.expectOne(URL).error(new ProgressEvent('error'));
    await settle();
    expect(s.current()).toBeUndefined();
  });

  it('reads again when asked, in place of a read on its way', async () => {
    const { s, http, settle, answer } = await setup();
    await settle(REFRESH_MS);
    const before = http.expectOne(URL);
    s.reload();
    await settle();
    expect(before.cancelled).toBe(true);
    await answer('degraded');
    expect(s.level()).toBe('degraded');
  });
});
