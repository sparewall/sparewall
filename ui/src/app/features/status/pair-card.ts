import { Component, computed, inject, input, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatCardModule } from '@angular/material/card';
import { MatDialog } from '@angular/material/dialog';
import { MatIconModule } from '@angular/material/icon';
import { firstValueFrom } from 'rxjs';

import { ApiClient, CallFailed } from '../../api/api-client';
import { SyncState } from '../../api/status.model';
import { Session } from '../../core/session';
import { ConfirmData, ConfirmDialog } from '../../shared/confirm-dialog';

/**
 * Why this node can't hand the gateway to its peer now, as the node
 * itself would refuse (sparewalld failover.rs `decide`), or null.
 */
export function failoverBlocked(role: string | undefined, sync: SyncState): string | null {
  if (!sync.peer) return 'This node has no peer.';
  // A held pair (cluster.hold) claims no gateway addresses: both nodes'
  // VRRP is in FAULT, which the status reply shows as the role.
  if (role === 'FAULT') {
    return 'This node is in FAULT: either the pair is held (cluster.hold), so no node claims the gateway addresses, or this node is unwell, and its peer may hold them.';
  }
  if (role !== 'MASTER')
    return `Only the master hands the gateway over; this node is ${role ?? 'of unknown VRRP state'}.`;
  if (!sync.peer_reachable) return `${sync.peer} can't be reached.`;
  if (sync.state !== 'in-sync')
    return `The pair isn't in sync (${sync.state}): fail over only an in-sync pair.`;
  if (sync.peer_health === 'failed') return `${sync.peer}'s health is failed.`;
  if (sync.peer_health === null) return `${sync.peer} can't say yet how its health is.`;
  return null;
}

/**
 * A pair's two manual operations (#313), for operators and up: hand the
 * gateway to the peer (the pair never fails back by itself), and end a
 * divergence by keeping one node's configuration.
 */
@Component({
  selector: 'app-pair-card',
  imports: [MatButtonModule, MatCardModule, MatIconModule],
  template: `
    @if (sync(); as y) {
      @if (y.peer) {
        <mat-card appearance="outlined" data-testid="pair">
          <mat-card-header>
            <mat-icon matCardAvatar>sync_alt</mat-icon>
            <mat-card-title>Pair</mat-card-title>
            <mat-card-subtitle>{{ node() }} ({{ role() }}) and {{ y.peer }}</mat-card-subtitle>
          </mat-card-header>
          <mat-card-content>
            <p>{{ summary() }}</p>
            @if (versions(); as v) {
              <p data-testid="versions">{{ v }}</p>
            }
            @if (result(); as r) {
              <p role="status">{{ r }}</p>
            }
            @if (failure(); as f) {
              <p class="problem" role="alert">{{ f }}</p>
            }
            @if (canAct()) {
              @if (blocked(); as why) {
                <p class="hint">{{ why }}</p>
              } @else if (y.peer_health === 'degraded') {
                <p class="hint">{{ y.peer }}'s health is degraded: see its Status page.</p>
              }
              @if (y.state === 'diverged' && !canGive()) {
                <p class="hint">
                  To keep this node's configuration, take it on {{ y.peer }}'s Status page, or ask
                  an admin.
                </p>
              }
            }
          </mat-card-content>
          @if (canAct()) {
            <mat-card-actions>
              <button matButton [disabled]="busy() || !!blocked()" (click)="failover(y)">
                <mat-icon>swap_horiz</mat-icon>
                Hand the gateway to {{ y.peer }}
              </button>
              @if (y.state === 'diverged') {
                @if (canGive()) {
                  <button matButton [disabled]="busy()" (click)="keep(y, node())">
                    Keep this node's (generation {{ y.active }})
                  </button>
                }
                <button matButton [disabled]="busy()" (click)="keep(y, y.peer)">
                  Take {{ y.peer }}'s (generation {{ y.peer_active }})
                </button>
              }
            </mat-card-actions>
          }
        </mat-card>
      }
    }
  `,
  styles: `
    .problem {
      color: var(--mat-sys-error);
    }
    .hint {
      color: var(--mat-sys-on-surface-variant);
      font: var(--mat-sys-body-small);
    }
  `,
})
export class PairCard {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(MatDialog);
  private readonly session = inject(Session);
  readonly sync = input<SyncState | undefined>();
  readonly node = input.required<string>();
  readonly role = input<string | undefined>();
  /** This node's version (#389). */
  readonly version = input<string | undefined>();
  protected readonly canAct = computed(() => this.session.can('operator'));
  /** Only an admin has the peer take this node's configuration (peer.rs may_give). */
  protected readonly canGive = computed(() => this.session.can('admin'));
  /** "In sync, at generation 9." and, when the nodes differ, where each is. */
  protected readonly summary = computed(() => {
    const y = this.sync();
    if (!y) return '';
    const state = y.state === 'in-sync' ? 'In sync' : `Sync: ${y.state}`;
    const where =
      y.peer_active !== null && y.peer_active !== y.active
        ? ` here and ${y.peer_active} on ${y.peer}`
        : '';
    return `${state}, at generation ${y.active}${where}.`;
  });
  /** Which release each node runs (#389): a pair partway through an upgrade runs two. */
  protected readonly versions = computed(() => {
    const y = this.sync();
    const ours = this.version();
    if (!y?.peer || !ours) return '';
    const theirs = y.peer_version;
    if (!theirs) return `This node runs ${ours}. ${y.peer} doesn't say which release it runs.`;
    if (theirs === ours) return `Both nodes run ${ours}.`;
    return `This node runs ${ours}, and ${y.peer} runs ${theirs}.`;
  });
  protected readonly blocked = computed(() => {
    const y = this.sync();
    return y ? failoverBlocked(this.role(), y) : 'No pair.';
  });
  protected readonly busy = signal(false);
  protected readonly result = signal<string | null>(null);
  protected readonly failure = signal<string | null>(null);

  protected async failover(y: SyncState): Promise<void> {
    // Asked for only when it was shown (#569): a peer that degrades after
    // that is refused.
    const degraded = y.peer_health === 'degraded';
    const warning = degraded
      ? `${y.peer}'s health is degraded: it works, but something there needs attention, so look at its Status page first. `
      : '';
    if (
      !(await this.confirm(
        `Hand the gateway to ${y.peer}?`,
        `${warning}${y.peer} takes the gateway addresses, and ${this.node()} becomes the backup. The pair never fails back by itself: hand it back the same way.`,
        degraded ? 'Fail over anyway' : 'Fail over',
      ))
    ) {
      return;
    }
    await this.run(async () => {
      const r = await this.api.call('org.sparewall.Cluster.Failover', {
        to: y.peer,
        ...(degraded ? { allow_degraded: true } : {}),
      });
      return r.message;
    });
  }

  protected async keep(y: SyncState, from: string | null): Promise<void> {
    if (!from) return;
    const here = from === this.node();
    if (
      !(await this.confirm(
        here ? `Keep ${this.node()}'s configuration?` : `Take ${from}'s configuration?`,
        here
          ? `${y.peer} runs generation ${y.active}'s configuration, from ${this.node()}, in place of its own (generation ${y.peer_active}).`
          : `${this.node()} runs ${from}'s configuration (generation ${y.peer_active}) in place of its own (generation ${y.active}).`,
        'Sync',
      ))
    ) {
      return;
    }
    await this.run(async () => {
      const r = await this.api.call('org.sparewall.Firewall.Sync', { from_node: from });
      return `Both nodes run ${from}'s configuration: generation ${r.generation.id} here.`;
    });
  }

  private async run(act: () => Promise<string>): Promise<void> {
    this.busy.set(true);
    this.result.set(null);
    this.failure.set(null);
    try {
      this.result.set(await act());
    } catch (e) {
      this.failure.set(e instanceof CallFailed ? e.message : 'It failed.');
    } finally {
      this.busy.set(false);
    }
  }

  private async confirm(title: string, text: string, action: string): Promise<boolean> {
    return !!(await firstValueFrom(
      this.dialog
        .open<ConfirmDialog, ConfirmData, boolean>(ConfirmDialog, { data: { title, text, action } })
        .afterClosed(),
    ));
  }
}
