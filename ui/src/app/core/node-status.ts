import { httpResource } from '@angular/common/http';
import { DestroyRef, Service, computed, inject, linkedSignal, signal } from '@angular/core';

import { callUrl } from '../api/api-client';
import { Reply } from '../api/api.model';
import { HealthState, SyncState, UpdateState } from '../api/status.model';
import { updateNotice } from '../shared/update-notice';
import { NodeEvents } from './node-events';
import { Session } from './session';

type StatusReply = Reply<'org.sparewall.Firewall.Status'>;

/** A reply, and when it came (ms since the epoch). */
interface Received {
  reply: StatusReply;
  at: number;
}

/** How often the status is read again while the page is visible. */
export const REFRESH_MS = 30_000;
/** A reply older than this is old: a refresh was missed. */
export const OLD_MS = 45_000;

/**
 * The node's status, for every page and the frame around them. It's read
 * again on each of the node's events, and every 30 s while the page is
 * visible: a check or a link that changes sends no event (#552).
 */
@Service()
export class NodeStatus {
  private readonly events = inject(NodeEvents);
  private readonly session = inject(Session);
  /** The time at the last refresh; a new one reads the status again. */
  private readonly now = signal(Date.now());
  private readonly asked = signal(0);

  private readonly resource = httpResource(
    () => {
      if (!this.session.can('viewer')) return undefined;
      this.session.login();
      this.events.count();
      this.now();
      this.asked();
      return { url: callUrl('org.sparewall.Firewall.Status'), method: 'POST', body: {} };
    },
    { parse: (raw): Received => ({ reply: raw as StatusReply, at: Date.now() }) },
  );

  /**
   * The last reply and when it came, kept while the next is read and when
   * that fails, but never into another sign-in.
   */
  readonly last = linkedSignal<{ login: unknown; value?: Received }, Received | undefined>({
    source: () => ({
      login: this.session.can('viewer') ? this.session.login() : undefined,
      value: this.resource.hasValue() ? this.resource.value() : undefined,
    }),
    computation: ({ login, value }, previous) =>
      login
        ? (value ?? (previous?.source.login === login ? previous.value : undefined))
        : undefined,
  }).asReadonly();

  readonly current = computed(() => this.last()?.reply);
  /** When the last reply came (ms since the epoch), once it's old. */
  readonly oldSince = computed(() => {
    const at = this.last()?.at;
    return at !== undefined && this.now() - at > OLD_MS ? at : undefined;
  });
  /** The status can't be read, and never was. */
  readonly unreadable = computed(() => !this.last() && !!this.resource.error());

  readonly node = computed(() => this.current()?.node);
  /** The other node of the pair, if this node has one (#268). */
  readonly peer = computed(
    () => (this.current()?.sync as unknown as SyncState | undefined)?.peer ?? null,
  );
  /** What the update check offers, if anything (#188). */
  readonly update = computed(() =>
    updateNotice(this.current()?.update as unknown as UpdateState | undefined),
  );
  /** The Sparewall version this node runs (#389). */
  readonly version = computed(
    () => (this.current()?.update as unknown as UpdateState | undefined)?.running,
  );
  /** ok, degraded or failed; nothing when the last reply is old. */
  readonly level = computed(() =>
    this.oldSince() === undefined
      ? (this.current()?.health as unknown as HealthState | undefined)?.level
      : undefined,
  );

  constructor() {
    const refresh = () => {
      if (document.visibilityState === 'visible') this.now.set(Date.now());
    };
    const timer = setInterval(refresh, REFRESH_MS);
    // A page that was hidden doesn't wait for the next refresh.
    document.addEventListener('visibilitychange', refresh);
    inject(DestroyRef).onDestroy(() => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', refresh);
    });
  }

  /** Read the status again now, in place of a read already on its way. */
  reload(): void {
    this.asked.update((n) => n + 1);
  }
}
