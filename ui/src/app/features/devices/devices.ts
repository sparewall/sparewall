import { Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatIconModule } from '@angular/material/icon';
import { MatTooltipModule } from '@angular/material/tooltip';
import { JsonSchema7 } from '@jsonforms/core';
import { firstValueFrom } from 'rxjs';

import { ApiClient, CallFailed } from '../../api/api-client';
import { DraftPage } from '../config/draft-page';
import { si } from '../status/history';
import { DeviceData, DeviceDialog, DeviceResult } from './device-dialog';
import {
  Device,
  DeviceState,
  Discovered,
  capUses,
  deviceFor,
  identifiedBy,
  maybeWas,
  namedBy,
  suggestName,
  withDevice,
  withMac,
} from './device-list';

/** How often the caps' rates are read again. */
export const RATE_INTERVAL_MS = 10_000;

/**
 * The document's devices (#365): what identifies each, and the addresses
 * the firewall matches it by now; and what the node sees on its inside
 * networks, to add as a device without typing its MAC. Edits collect in
 * a draft, reviewed and applied together.
 */
@Component({
  selector: 'app-devices',
  imports: [MatButtonModule, MatIconModule, MatTooltipModule],
  templateUrl: './devices.html',
  styleUrl: './devices.scss',
})
export class Devices extends DraftPage implements OnInit {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(MatDialog);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly states = signal<Map<string, DeviceState>>(new Map());
  protected readonly discovered = signal<Discovered[]>([]);
  protected readonly loading = signal(false);
  protected readonly problem = signal<string | null>(null);
  protected readonly capUses = capUses;
  protected readonly si = si;
  /** A device is capped: show the caps, and keep their rates fresh. */
  protected readonly capped = computed(() =>
    [...this.states().values()].some((s) => s.cap_down != null || s.cap_up != null),
  );

  /** The draft's devices, by name, with what the node matches each by. */
  protected readonly devices = computed(() => {
    const all = this.draft()?.devices ?? {};
    const was = this.current.hasValue() ? (this.current.value().config.devices ?? {}) : {};
    return Object.entries(all)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, device]) => ({
        name,
        device,
        by: identifiedBy(device),
        state: this.states().get(name),
        edited: JSON.stringify(was[name]) !== JSON.stringify(device),
      }));
  });
  /** Devices taken out of the draft, not yet applied. */
  protected readonly removed = computed(() => {
    const now = this.draft()?.devices ?? {};
    const was = this.current.hasValue() ? (this.current.value().config.devices ?? {}) : {};
    return Object.keys(was).filter((n) => !(n in now));
  });
  /**
   * What the node sees, each with the device that names it in the draft,
   * which may differ from the node's (review of #434): those no device
   * names first, then the rest.
   */
  protected readonly seen = computed(() => {
    const d = this.draft();
    return this.discovered()
      .map((x) => ({
        ...x,
        was: d ? maybeWas(x, d) : undefined,
        named: d ? namedBy(d, x.mac, x.reservation) : (x.device ?? undefined),
      }))
      .sort(
        (a, b) =>
          Number(!!a.named) - Number(!!b.named) ||
          (a.hostname ?? '~').localeCompare(b.hostname ?? '~') ||
          a.mac.localeCompare(b.mac),
      );
  });

  ngOnInit(): void {
    void this.load();
    // The node looks at the caps' classes every 10 s: their rates as
    // often, while the page is in view.
    const timer = setInterval(() => {
      if (this.capped() && !this.loading() && document.visibilityState === 'visible')
        void this.refreshStates();
    }, RATE_INTERVAL_MS);
    this.destroyRef.onDestroy(() => clearInterval(timer));
  }

  /** The devices' states again, quietly: a failure keeps the last. */
  async refreshStates(): Promise<void> {
    try {
      const s = await this.api.call('org.sparewall.Diagnostics.Devices', {});
      this.states.set(new Map(s.devices.map((x) => [x.name, x])));
    } catch {
      // The next round, or Refresh, tries again.
    }
  }

  async load(): Promise<void> {
    this.loading.set(true);
    this.problem.set(null);
    try {
      const [s, d] = await Promise.all([
        this.api.call('org.sparewall.Diagnostics.Devices', {}),
        this.api.call('org.sparewall.Diagnostics.Discovered', {}),
      ]);
      this.states.set(new Map(s.devices.map((x) => [x.name, x])));
      this.discovered.set(d.devices);
    } catch (e) {
      this.problem.set(e instanceof CallFailed ? e.message : 'The node could not be read.');
    } finally {
      this.loading.set(false);
    }
  }

  protected add(x?: Discovered): Promise<void> {
    const d = this.draft();
    if (!d) return Promise.resolve();
    return this.edit(undefined, x ? deviceFor(x) : {}, x ? suggestName(x, d) : undefined);
  }

  /** A changed MAC: add it to the device it was. */
  protected addMac(x: Discovered & { was?: string }): void {
    const d = this.draft();
    const base = this.draftBase();
    if (!d || !x.was) return;
    this.draft.set(withMac(d, x.was, x.mac));
    this.draftBase.set(base);
  }

  protected async edit(name?: string, device?: Device, suggested?: string): Promise<void> {
    const schema = this.schema()?.properties?.['devices']?.additionalProperties as
      JsonSchema7 | undefined;
    // The draft and its base as they are now: the edit goes onto these,
    // even if the node's configuration changes while the dialog is open.
    const d = this.draft();
    const base = this.draftBase();
    if (!schema || !d) return;
    const taken = [...Object.keys(d.devices ?? {}), ...Object.keys(d.objects ?? {})].filter(
      (n) => n !== name,
    );
    this.holding.update((n) => n + 1);
    try {
      const r = await firstValueFrom(
        this.dialog
          .open<DeviceDialog, DeviceData, DeviceResult>(DeviceDialog, {
            data: {
              name,
              suggested,
              device: device ?? (name ? (d.devices?.[name] ?? {}) : {}),
              schema,
              taken,
              readonly: !this.session.can('operator'),
            },
            width: '640px',
            maxHeight: '90dvh',
          })
          .afterClosed(),
      );
      if (!r) return;
      this.draft.set(
        'remove' in r ? withDevice(d, name!, undefined) : withDevice(d, r.name, r.device, name),
      );
      this.draftBase.set(base);
    } finally {
      this.holding.update((n) => n - 1);
    }
  }
}
