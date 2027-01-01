import { DatePipe, DecimalPipe, NgTemplateOutlet, PercentPipe } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatCardModule } from '@angular/material/card';
import { MatChipsModule } from '@angular/material/chips';
import { MatDialog } from '@angular/material/dialog';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSnackBar } from '@angular/material/snack-bar';
import { firstValueFrom } from 'rxjs';

import { ApiClient, CallFailed } from '../../api/api-client';
import { NodeStatus } from '../../core/node-status';
import { Session } from '../../core/session';
import { ConfirmData, ConfirmDialog } from '../../shared/confirm-dialog';
import { HealthState, Lifetimed, SyncState } from '../../api/status.model';
import { checkProblem, mixedImages, updateNotice } from '../../shared/update-notice';
import { BackupCard } from './backup-card';
import { MetricsHistory } from './history';
import { PairCard } from './pair-card';
import { UpgradePanel } from './upgrade-panel';

const LEVEL_ICON: Record<string, string> = {
  ok: 'check_circle',
  degraded: 'warning',
  failed: 'error',
};

const LEVEL_TEXT: Record<string, string> = {
  ok: 'Healthy',
  degraded: 'Degraded',
  failed: 'Failed',
};

/**
 * Checks that stay degraded until someone has seen them, and clear with
 * `sparewall health ack` (#314): SELinux denials for the coordinator, and
 * a scheduled upgrade that failed.
 */
export const ACKABLE = ['selinux', 'upgrade'];

/** The checks that aren't ok, the failed ones first. */
function problemsFirst<C extends { level: string }>(checks: C[]): C[] {
  const failed = checks.filter((c) => c.level === 'failed');
  return [...failed, ...checks.filter((c) => c.level !== 'failed' && c.level !== 'ok')];
}

/** A check's message without the CLI's "acknowledge(d) with: sparewall health ack …" hint. */
export function withoutHint(message: string): string {
  return message
    .replace(/;\s*acknowledge with: sparewall health ack \S+/, '')
    .replace(/acknowledged with: sparewall health ack \S+/, 'acknowledged')
    .trim();
}

/** The node at a glance, kept current by its events and a refresh every 30 s. */
@Component({
  selector: 'app-status',
  imports: [
    DatePipe,
    DecimalPipe,
    NgTemplateOutlet,
    PercentPipe,
    MatButtonModule,
    MatCardModule,
    MatChipsModule,
    MatIconModule,
    MatProgressBarModule,
    UpgradePanel,
    MetricsHistory,
    BackupCard,
    PairCard,
  ],
  templateUrl: './status.html',
  styleUrl: './status.scss',
})
export class Status {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);
  protected readonly session = inject(Session);
  protected readonly acking = signal(false);

  /** Whether an admin can acknowledge this check here. */
  protected ackable(c: { name: string; level: string }): boolean {
    return c.level !== 'ok' && ACKABLE.includes(c.name) && this.session.can('admin');
  }

  /** Acknowledge a check on this node, after showing what is acknowledged. */
  protected async ack(c: { name: string; message: string }): Promise<void> {
    const ok = await firstValueFrom(
      this.dialog
        .open<ConfirmDialog, ConfirmData, boolean>(ConfirmDialog, {
          data: {
            title: `Acknowledge ${c.name}?`,
            text: `${withoutHint(c.message)}. The check is ok again until there's something new; it records who acknowledged it.`,
            action: 'Acknowledge',
          },
        })
        .afterClosed(),
    );
    if (!ok) return;
    this.acking.set(true);
    try {
      await this.api.call('org.sparewall.Firewall.AckHealth', { name: c.name });
      this.snack.open(`Acknowledged ${c.name}.`, undefined, { duration: 4000 });
      this.status.reload();
    } catch (e) {
      this.snack.open(e instanceof CallFailed ? e.message : 'Acknowledging failed.', 'Close');
    } finally {
      this.acking.set(false);
    }
  }

  protected readonly status = inject(NodeStatus);
  private readonly value = this.status.current;

  protected readonly sync = computed(() => this.value()?.sync);
  protected readonly peer = computed(() => peerHealth(this.sync()));
  protected readonly health = computed(() => this.value()?.health);
  /** The checks to act on: failed, then degraded, each in the node's order (#553). */
  protected readonly problems = computed(() => problemsFirst(this.health()?.checks ?? []));
  protected readonly passing = computed(
    () => this.health()?.checks.filter((c) => c.level === 'ok') ?? [],
  );
  /** The `backup` check: the last run, or why it failed (#311). */
  protected readonly backupCheck = computed(() =>
    this.health()?.checks.find((c) => c.name === 'backup'),
  );
  protected readonly conntrack = computed(() => this.value()?.conntrack);
  protected readonly update = computed(() => this.value()?.update);
  /** The Updates card's title (#389): what's offered, or where the check stands. */
  protected readonly updateTitle = computed(() => {
    const u = this.update();
    if (this.notice()) return this.notice()!.title;
    if (u?.enabled && !u.error && u.available === 'none') return 'Up to date';
    return 'Updates';
  });
  protected readonly checking = signal(false);
  /** What the last Check now said, until the status reply catches up. */
  protected readonly checked = signal<string | null>(null);

  /** Check the channel now (#389): a viewer may; the background answer refreshes too. */
  protected async checkNow(): Promise<void> {
    this.checking.set(true);
    this.checked.set(null);
    try {
      const r = await this.api.call('org.sparewall.Upgrade.Check', {});
      this.checked.set(
        r.available
          ? `${r.version ?? 'An update'} is available on ${r.target}.`
          : `Up to date with ${r.target}${r.note ? ` (${r.note})` : ''}.`,
      );
    } catch (e) {
      this.checked.set(
        e instanceof CallFailed ? `The check failed: ${e.message}` : 'The check failed.',
      );
    } finally {
      this.checking.set(false);
    }
  }
  protected readonly notice = computed(() => updateNotice(this.update()));
  /** Whether there's an upgrade to start: the offer, the one before it, or one to finish. */
  protected readonly upgradable = computed(() => {
    const n = this.notice();
    return (!!n && (!n.blocked || !!n.first)) || !!this.mixed();
  });
  protected readonly checkProblem = computed(() => checkProblem(this.update()));
  protected readonly mixed = computed(() => mixedImages(this.sync()));
  protected readonly upgradeDocs =
    'https://github.com/sparewall/sparewall/blob/main/docs/operations.md#upgrades';
  protected readonly links = computed(() =>
    Object.entries(this.value()?.links ?? {})
      .filter(([name]) => name !== 'lo')
      .map(([name, state]) => ({ name, ...linkState(state) })),
  );

  protected readonly ipv6 = computed(() => Object.entries(this.value()?.ipv6 ?? {}));

  protected readonly schedules = computed(() => Object.entries(this.value()?.schedules ?? {}));
  protected readonly wallTime = wallTime;

  protected readonly levelIcon = (level: string) => LEVEL_ICON[level] ?? 'help';

  protected levelText(level: string): string {
    return LEVEL_TEXT[level] ?? level;
  }

  /** Seconds as `1h30m`, `45m` or `30s`. */
  protected duration(s: number): string {
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    const m = Math.floor((s % 3600) / 60);
    return m ? `${Math.floor(s / 3600)}h${m}m` : `${Math.floor(s / 3600)}h`;
  }

  /** A delegated prefix's lifetimes left: `preferred 30m, valid 1h`. */
  protected lifetimes(d: Lifetimed): string {
    const parts: string[] = [];
    if (d.preferred_seconds !== undefined)
      parts.push(`preferred ${this.duration(d.preferred_seconds)}`);
    if (d.valid_seconds !== undefined) parts.push(`valid ${this.duration(d.valid_seconds)}`);
    return parts.join(', ');
  }

  /** What is wrong, by check, or that nothing is. */
  protected summary(h: HealthState): string {
    const bad = problemsFirst(h.checks).map((c) => c.name);
    return bad.length
      ? `Needs attention: ${bad.join(', ')}.`
      : `All ${h.checks.length} checks pass.`;
  }
}

/** The other node's health, as this one last heard it (#554); null on a single node. */
export function peerHealth(
  y: SyncState | undefined,
): { name: string; role: string | null; level: string | null; text: string } | null {
  if (!y?.peer) return null;
  const level = (y.peer_reachable && y.peer_level) || null;
  let text = `${y.peer} can't say yet how its health is.`;
  if (!y.peer_reachable) text = `${y.peer} doesn't answer.`;
  else if (level === 'ok') text = 'Nothing needs attention there.';
  else if (level) text = `Something there needs attention: see ${y.peer}'s own Status page.`;
  return { name: y.peer, role: (y.peer_reachable && y.peer_role) || null, level, text };
}

/**
 * A link's state as the page says it (#551). A tunnel has no carrier to
 * report, so the kernel's `unknown` is no fault; anything else that isn't
 * up is down, as in the `links` check.
 */
function linkState(state: string): { level: 'up' | 'down' | 'none'; text: string } {
  if (state === 'up') return { level: 'up', text: state };
  if (state === 'unknown') return { level: 'none', text: 'no carrier state' };
  return { level: 'down', text: state };
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/**
 * When a schedule next changes, as the node's clock says it: `Tue 07:00`.
 * The time is the node's local one (#331), not the browser's, as that's
 * the time the schedule is written in.
 */
export function wallTime(until?: string | null): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(until ?? '');
  if (!m) return 'further notice';
  const day = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay();
  return `${DAYS[day]} ${m[4]}:${m[5]}`;
}
