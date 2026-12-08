import { httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatIconModule } from '@angular/material/icon';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatTableModule } from '@angular/material/table';

import { ApiClient, callUrl } from '../../api/api-client';
import { Reply, Schemas } from '../../api/api.model';
import { Session } from '../../core/session';
import { ConfigChanges } from '../config/config-changes';
import { references, secretNameOk } from '../secrets/references';
import { wireguardKey } from '../secrets/wireguard-key';
import { VpnConfig, VpnConfigData } from './vpn-config';

export interface VpnPeerRow {
  instance: string;
  peer: string;
  addresses: string;
  site: boolean;
  ports: number[];
  /** It has a preshared key: post-quantum, not X25519 alone (#498). */
  psk: boolean;
}

/** The document's VPN peers, by instance, for the table. */
export function peerRows(vpn: Record<string, unknown> | null | undefined): VpnPeerRow[] {
  const rows: VpnPeerRow[] = [];
  for (const [instance, v] of Object.entries(vpn ?? {})) {
    const inst = v as {
      listen_port: number;
      extra_ports?: number[];
      peers?: Record<
        string,
        { addresses?: string[]; endpoint?: string | null; preshared_key?: string | null }
      >;
    };
    const ports = [inst.listen_port, ...(inst.extra_ports ?? [])];
    for (const [peer, p] of Object.entries(inst.peers ?? {})) {
      rows.push({
        instance,
        peer,
        addresses: (p.addresses ?? []).join(', '),
        site: !!p.endpoint,
        ports,
        psk: !!p.preshared_key,
      });
    }
  }
  return rows;
}

/**
 * A name for a peer's new preshared key, `psk-<instance>-<peer>-<tag>`,
 * kept to the node's rules for secret names and clear of those `taken`.
 * The random tag keeps two admins adding keys at once from choosing the
 * same name, where one's cleanup could remove the other's key.
 */
export function pskName(
  instance: string,
  peer: string,
  taken: Set<string>,
  tag: () => string = randomTag,
): string {
  const base = `psk-${instance}-${peer}`.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 55);
  for (;;) {
    const name = `${base}-${tag()}`;
    if (!taken.has(name) && secretNameOk(name)) return name;
  }
}

function randomTag(): string {
  const b = crypto.getRandomValues(new Uint8Array(4));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

/** `doc` with the peer's `preshared_key` set to the secret `name`. */
export function withPsk<D>(doc: D, instance: string, peer: string, name: string): D {
  const draft = structuredClone(doc) as {
    vpn: Record<string, { peers: Record<string, Record<string, unknown>> }>;
  };
  draft.vpn[instance].peers[peer]['preshared_key'] = `secret:${name}`;
  return draft as D;
}

/** VPN peers (#310), and for admins each peer's configuration. */
@Component({
  selector: 'app-vpn',
  imports: [MatButtonModule, MatIconModule, MatTableModule],
  template: `
    <header class="page-header">
      <h1>VPN</h1>
      <span class="subtitle">Remote-access and site-to-site peers</span>
    </header>
    @if (config.error()) {
      <p class="problem" role="alert">The configuration could not be read.</p>
    }
    @if (config.hasValue()) {
      @if (!rows().length) {
        <p>No VPN peers: add them under the configuration's VPN section.</p>
      } @else {
        <div class="panel">
          <table mat-table [dataSource]="rows()">
            <ng-container matColumnDef="instance">
              <th mat-header-cell *matHeaderCellDef>Instance</th>
              <td mat-cell *matCellDef="let r">{{ r.instance }}</td>
            </ng-container>
            <ng-container matColumnDef="peer">
              <th mat-header-cell *matHeaderCellDef>Peer</th>
              <td mat-cell *matCellDef="let r">{{ r.peer }}</td>
            </ng-container>
            <ng-container matColumnDef="kind">
              <th mat-header-cell *matHeaderCellDef>Kind</th>
              <td mat-cell *matCellDef="let r">{{ r.site ? 'Site-to-site' : 'Remote access' }}</td>
            </ng-container>
            <ng-container matColumnDef="addresses">
              <th mat-header-cell *matHeaderCellDef>Addresses</th>
              <td mat-cell *matCellDef="let r">{{ r.addresses }}</td>
            </ng-container>
            <ng-container matColumnDef="psk">
              <th mat-header-cell *matHeaderCellDef>Preshared key</th>
              <td mat-cell *matCellDef="let r">
                @if (r.psk) {
                  Yes
                } @else {
                  <span
                    class="none"
                    title="X25519 alone: traffic recorded now could be decrypted once quantum computers break it"
                  >
                    <mat-icon inline>warning</mat-icon> None
                  </span>
                }
              </td>
            </ng-container>
            <ng-container matColumnDef="actions">
              <th mat-header-cell *matHeaderCellDef>
                <span class="cdk-visually-hidden">Actions</span>
              </th>
              <td mat-cell *matCellDef="let r">
                @if (session.can('admin')) {
                  @if (!r.psk) {
                    <button matButton [disabled]="busy()" (click)="addPsk(r)">
                      <mat-icon>key</mat-icon>
                      Add a preshared key
                    </button>
                  }
                  <button matButton (click)="open(r)">
                    <mat-icon>qr_code</mat-icon>
                    Configuration
                  </button>
                }
              </td>
            </ng-container>
            <tr mat-header-row *matHeaderRowDef="columns"></tr>
            <tr mat-row *matRowDef="let row; columns: columns"></tr>
          </table>
        </div>
        @if (unprotected()) {
          <p class="hint">
            A peer without a preshared key relies on X25519 alone: its traffic, recorded now, could
            be decrypted once quantum computers break X25519. Adding one changes the peer’s
            configuration too, so its device needs the new one.
          </p>
        }
      }
      @for (p of problems(); track $index) {
        <p class="problem" role="alert">{{ p }}</p>
      }
    }
  `,
  styles: `
    table {
      width: 100%;
    }
    .problem {
      color: var(--mat-sys-error);
    }
    .none {
      color: var(--mat-sys-error);
    }
    .hint {
      color: var(--mat-sys-on-surface-variant);
      font: var(--mat-sys-body-small);
    }
  `,
})
export class Vpn {
  private readonly dialog = inject(MatDialog);
  private readonly api = inject(ApiClient);
  private readonly changes = inject(ConfigChanges);
  private readonly snack = inject(MatSnackBar);
  protected readonly session = inject(Session);
  protected readonly busy = signal(false);
  protected readonly problems = signal<string[]>([]);
  protected readonly config = httpResource<Reply<'org.sparewall.Firewall.GetConfig'>>(() => ({
    url: callUrl('org.sparewall.Firewall.GetConfig'),
    method: 'POST',
    body: {},
  }));
  protected readonly rows = computed(() =>
    this.config.hasValue()
      ? peerRows(this.config.value().config.vpn as Record<string, unknown> | undefined)
      : [],
  );
  protected readonly unprotected = computed(() => this.rows().some((r) => !r.psk));
  protected readonly columns = ['instance', 'peer', 'kind', 'addresses', 'psk', 'actions'];

  /**
   * Give a peer a new preshared key: made here, stored as a cluster
   * secret under a name of its own, then the change that references it,
   * reviewed and applied as any other. Not applied, the secret goes
   * again, but only once the node's active document is seen not to
   * reference it: a reply lost after the node applied the change would
   * otherwise look like a refusal.
   */
  protected async addPsk(r: VpnPeerRow): Promise<void> {
    if (!this.config.hasValue()) return;
    const { config, generation } = this.config.value();
    this.busy.set(true);
    this.problems.set([]);
    let stored: string | undefined;
    try {
      const { secrets } = await this.api.call('org.sparewall.Secrets.List', {});
      const name = pskName(r.instance, r.peer, new Set(secrets.map((s) => s.name)));
      await this.api.call('org.sparewall.Secrets.Set', {
        name,
        value: wireguardKey(),
        cluster: true,
      });
      stored = name;
      const draft = withPsk<Schemas['Document']>(config, r.instance, r.peer, name);
      const done = await this.changes.review(draft, generation.id);
      if (done.applied) {
        stored = undefined;
        this.config.reload();
        this.snack.open(
          `${r.peer} has a preshared key. Give its device the new configuration.`,
          undefined,
          { duration: 8000 },
        );
      } else {
        this.problems.set(done.problems);
      }
    } catch (e) {
      this.problems.set([e instanceof Error ? e.message : String(e)]);
    } finally {
      if (stored) await this.dropUnused(stored);
      this.busy.set(false);
    }
  }

  /** Delete the secret `name` if the active document doesn't use it. */
  private async dropUnused(name: string): Promise<void> {
    try {
      const { config } = await this.api.call('org.sparewall.Firewall.GetConfig', {});
      if (references(config, name).length) {
        // Applied after all.
        this.config.reload();
        return;
      }
      await this.api.call('org.sparewall.Secrets.Delete', { name });
    } catch {
      // Unsure: an unused secret is harmless; a deleted one in use isn't.
    }
  }

  protected open(r: VpnPeerRow): void {
    this.dialog.open<VpnConfig, VpnConfigData>(VpnConfig, {
      data: { instance: r.instance, peer: r.peer, ports: r.ports, site: r.site },
      width: '520px',
    });
  }
}
