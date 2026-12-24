import { DestroyRef, Service, computed, inject, signal } from '@angular/core';

import { ApiClient } from '../api/api-client';
import { SyncState } from '../api/status.model';
import { NodeStatus } from './node-status';

/** The change to revert isn't pending any more, so there's nothing to revert. */
export class NotPending extends Error {
  constructor(id: number) {
    super(`Generation ${id} isn't waiting for confirmation any more. Nothing was changed.`);
  }
}

const pendingOf = (s: { sync?: unknown } | undefined) =>
  (s?.sync as SyncState | undefined)?.pending ?? undefined;

/**
 * A generation that waits for confirmation, and the seconds left before
 * the node reverts it by itself, counted down here between the node's
 * replies.
 */
@Service()
export class PendingChange {
  private readonly api = inject(ApiClient);
  private readonly status = inject(NodeStatus);
  private readonly now = signal(Date.now());
  /** The generation confirmed or reverted here: a reply from before that still has it. */
  private readonly settled = signal<number | undefined>(undefined);

  private readonly acting = signal(false);
  /** Whether a confirm or a revert is on its way. */
  readonly busy = this.acting.asReadonly();

  /** The pending generation and when it reverts (ms since the epoch). */
  private readonly pending = computed(() => {
    const last = this.status.last();
    const p = pendingOf(last?.reply);
    if (!last || !p || p.id === this.settled()) return undefined;
    return { id: p.id, deadline: last.at + p.reverts_in * 1000 };
  });

  readonly secondsLeft = computed(() => {
    const p = this.pending();
    return p ? Math.max(0, Math.ceil((p.deadline - this.now()) / 1000)) : 0;
  });
  /** Nothing once its time is up: the node has reverted it, answering or not. */
  readonly id = computed(() => (this.secondsLeft() > 0 ? this.pending()?.id : undefined));

  constructor() {
    const timer = setInterval(() => this.now.set(Date.now()), 1000);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }

  /** Keep the pending generation. */
  confirm(): Promise<boolean> {
    return this.once(async (id) => {
      await this.api.call('org.sparewall.Firewall.Confirm', { id });
    });
  }

  /** Go back to the generation before the pending one now, without waiting. */
  revert(): Promise<boolean> {
    return this.once(async (id) => {
      // With no change pending, Rollback goes back from the active
      // generation: one too many. What's shown may be old, so ask first,
      // and look at the time again, as the answer may have taken a while.
      const s = await this.api.call('org.sparewall.Firewall.Status', {});
      const p = pendingOf(s);
      this.now.set(Date.now());
      if (p?.id !== id || p.reverts_in <= 0 || this.id() !== id) {
        this.status.reload();
        throw new NotPending(id);
      }
      await this.api.call('org.sparewall.Firewall.Rollback', {});
    });
  }

  /**
   * Do one thing to the pending generation, one at a time: a second
   * Rollback would go back from the generation the first went to. False
   * when there was nothing to do, or something else is being done.
   */
  private async once(action: (id: number) => Promise<void>): Promise<boolean> {
    const id = this.id();
    if (id === undefined || this.acting()) return false;
    this.acting.set(true);
    try {
      await action(id);
      this.settled.set(id);
      this.status.reload();
      return true;
    } finally {
      this.acting.set(false);
    }
  }
}
