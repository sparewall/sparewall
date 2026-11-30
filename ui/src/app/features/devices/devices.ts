import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatIconModule } from '@angular/material/icon';
import { MatTooltipModule } from '@angular/material/tooltip';
import { JsonSchema7 } from '@jsonforms/core';
import { firstValueFrom } from 'rxjs';

import { ApiClient, CallFailed } from '../../api/api-client';
import { DraftPage } from '../config/draft-page';
import { DeviceData, DeviceDialog, DeviceResult } from './device-dialog';
import {
  Device,
  DeviceState,
  Discovered,
  deviceFor,
  identifiedBy,
  maybeWas,
  suggestName,
  withDevice,
  withMac,
} from './device-list';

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

  protected readonly states = signal<Map<string, DeviceState>>(new Map());
  protected readonly discovered = signal<Discovered[]>([]);
  protected readonly loading = signal(false);
  protected readonly problem = signal<string | null>(null);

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
  /** What the node sees: those no device names first, then the rest. */
  protected readonly seen = computed(() => {
    const d = this.draft();
    return this.discovered()
      .map((x) => ({ ...x, was: d ? maybeWas(x, d) : undefined }))
      .sort(
        (a, b) =>
          Number(!!a.device) - Number(!!b.device) ||
          (a.hostname ?? '~').localeCompare(b.hostname ?? '~') ||
          a.mac.localeCompare(b.mac),
      );
  });

  ngOnInit(): void {
    void this.load();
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

  /** A MAC's device in the draft (which may differ from the node's). */
  protected named(x: Discovered): string | undefined {
    const all = this.draft()?.devices ?? {};
    for (const [n, d] of Object.entries(all)) if (d.mac?.includes(x.mac)) return n;
    return x.device ?? undefined;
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
            maxHeight: '90vh',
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
