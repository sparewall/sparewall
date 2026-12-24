import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiClient } from '../api/api-client';
import { NodeStatus } from './node-status';
import { NotPending, PendingChange } from './pending-change';

const status = (pending: { id: number; reverts_in: number } | null) => ({ sync: { pending } });

describe('PendingChange', () => {
  // What the page last read, and what the node says when asked now.
  const last = signal<{ reply: object; at: number } | undefined>(undefined);
  let node: object;
  let calls: string[];
  // What the node's answers wait for.
  let held: Promise<void> | undefined;
  const reload = vi.fn();

  beforeEach(() => {
    vi.useFakeTimers();
    calls = [];
    held = undefined;
    reload.mockClear();
    last.set({ reply: status({ id: 12, reverts_in: 60 }), at: Date.now() });
    node = status({ id: 12, reverts_in: 60 });
    TestBed.configureTestingModule({
      providers: [
        { provide: NodeStatus, useValue: { last, reload } },
        {
          provide: ApiClient,
          useValue: {
            call: async (m: string) => {
              calls.push(m.split('.').pop()!);
              await held;
              return node;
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
    expect(calls).toEqual(['Status', 'Rollback']);
    expect(reload).toHaveBeenCalled();
  });

  it.each([
    ['none is pending', null],
    ['another is pending', { id: 14, reverts_in: 60 }],
    ['its time is just up', { id: 12, reverts_in: 0 }],
  ])('rolls nothing back when %s on the node now', async (_, pending) => {
    const p = TestBed.inject(PendingChange);
    node = status(pending);
    await expect(p.revert()).rejects.toThrow(NotPending);
    expect(calls).toEqual(['Status']);
    expect(reload).toHaveBeenCalled();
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
    expect(calls).toEqual(['Status', 'Rollback']);
  });

  it('rolls nothing back when the time runs out while the node is asked', async () => {
    const p = TestBed.inject(PendingChange);
    let answer!: () => void;
    held = new Promise((r) => (answer = r));
    const revert = expect(p.revert()).rejects.toThrow(NotPending);
    vi.advanceTimersByTime(61_000);
    answer();
    await revert;
    expect(calls).toEqual(['Status']);
    expect(p.busy()).toBe(false);
  });
});
