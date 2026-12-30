import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiClient, CallFailed } from '../api/api-client';
import { ApiError } from '../api/api.model';
import { NodeStatus } from './node-status';
import { NotPending, PendingChange } from './pending-change';

const refused = (error: string) =>
  new CallFailed(409, { error, message: error, parameters: {} } as unknown as ApiError);

const status = (pending: { id: number; reverts_in: number } | null) => ({ sync: { pending } });

describe('PendingChange', () => {
  // What the page last read, and what the node refuses a call with.
  const last = signal<{ reply: object; at: number } | undefined>(undefined);
  let refusal: CallFailed | undefined;
  let calls: [string, object][];
  // What the node's answers wait for.
  let held: Promise<void> | undefined;
  const reload = vi.fn();

  beforeEach(() => {
    vi.useFakeTimers();
    calls = [];
    held = undefined;
    reload.mockClear();
    last.set({ reply: status({ id: 12, reverts_in: 60 }), at: Date.now() });
    refusal = undefined;
    TestBed.configureTestingModule({
      providers: [
        { provide: NodeStatus, useValue: { last, reload } },
        {
          provide: ApiClient,
          useValue: {
            call: async (m: string, parameters: object) => {
              calls.push([m.split('.').pop()!, parameters]);
              await held;
              if (refusal) throw refusal;
              return {};
            },
          },
        },
      ],
    });
  });

  afterEach(() => {
    TestBed.resetTestingModule();
    vi.useRealTimers();
  });

  it('counts down from when the reply came, and ends by itself without another', () => {
    const p = TestBed.inject(PendingChange);
    vi.advanceTimersByTime(20_000);
    expect([p.id(), p.secondsLeft()]).toEqual([12, 40]);
    vi.advanceTimersByTime(40_000);
    expect([p.id(), p.secondsLeft()]).toEqual([undefined, 0]);
  });

  it('reverts nothing once the time is up', async () => {
    const p = TestBed.inject(PendingChange);
    vi.advanceTimersByTime(61_000);
    await p.revert();
    expect(calls).toEqual([]);
  });

  it('reverts the change it shows', async () => {
    const p = TestBed.inject(PendingChange);
    await p.revert();
    expect(calls).toEqual([['Rollback', { pending: 12 }]]);
    expect(reload).toHaveBeenCalled();
  });

  it('says so when the node has nothing to revert any more', async () => {
    const p = TestBed.inject(PendingChange);
    refusal = refused('org.sparewall.Firewall.NotPending');
    await expect(p.revert()).rejects.toThrow(NotPending);
    expect(reload).toHaveBeenCalled();
    expect(p.busy()).toBe(false);
  });

  it('passes on any other refusal', async () => {
    const p = TestBed.inject(PendingChange);
    refusal = refused('org.sparewall.Firewall.PermissionDenied');
    await expect(p.revert()).rejects.toBe(refusal);
  });

  it.each(['confirm', 'revert'] as const)(
    "isn't brought back by a reply from before the %s",
    async (action) => {
      const p = TestBed.inject(PendingChange);
      await p[action]();
      last.set({ reply: status({ id: 12, reverts_in: 58 }), at: Date.now() });
      expect(p.id()).toBeUndefined();
      last.set({ reply: status({ id: 13, reverts_in: 60 }), at: Date.now() });
      expect(p.id()).toBe(13);
    },
  );

  it('does one thing at a time: no second revert, nor a confirm during one', async () => {
    const p = TestBed.inject(PendingChange);
    let answer!: () => void;
    held = new Promise((r) => (answer = r));
    const first = p.revert();
    expect(p.busy()).toBe(true);
    expect(await p.revert()).toBe(false);
    expect(await p.confirm()).toBe(false);
    answer();
    expect(await first).toBe(true);
    expect(p.busy()).toBe(false);
    expect(calls).toEqual([['Rollback', { pending: 12 }]]);
  });
});
