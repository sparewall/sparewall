import { ChangeDetectionStrategy, ChangeDetectorRef, Component, inject } from '@angular/core';
import { JsonFormsControl, JsonFormsModule } from '@jsonforms/angular';
import {
  Actions,
  ControlProps,
  Generate,
  JsonSchema7,
  RankedTester,
  UISchemaElement,
  rankWith,
  schemaMatches,
} from '@jsonforms/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatExpansionModule } from '@angular/material/expansion';
import { MatIconModule } from '@angular/material/icon';

import { firstValueFrom } from 'rxjs';

import { ConfirmData, ConfirmDialog } from '../../shared/confirm-dialog';
import { WARNING_KEYWORD } from './warning-fields';
import { NameData, NameDialog } from '../../shared/name-dialog';
import { FIXED, isMap } from './form-schema';
import { formName, realName } from './form-names';
import { objectLayout } from './layout';

/**
 * A map of named things (networks, zones, policies, ...): one panel per
 * name with the entry's own form, and adding, renaming and removing names.
 * JSON Forms has no renderer for `additionalProperties`.
 */
@Component({
  selector: 'app-map-control',
  imports: [JsonFormsModule, MatButtonModule, MatExpansionModule, MatIconModule],
  templateUrl: './map-control.html',
  styleUrl: './map-control.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class MapControl extends JsonFormsControl {
  private readonly cd = inject(ChangeDetectorRef);
  private readonly dialog = inject(MatDialog);
  /** The entries' names as the form has them (`form-names.ts`). */
  protected names: string[] = [];
  protected readonly realName = realName;
  /** Every key, entries or not: a new name must not take one. */
  private taken: string[] = [];
  protected entrySchema: JsonSchema7 = {};
  protected entryUiSchema: UISchemaElement = { type: 'VerticalLayout' };
  /** Entries holding a field the node refused (#305): marked, and opened. */
  protected faulty = new Set<string>();
  /** Entries holding a field the node warns about (#375), and none refused. */
  protected warned = new Set<string>();

  override mapAdditionalProps(props: ControlProps): void {
    const data = (props.data ?? {}) as Record<string, unknown>;
    const fixed = new Set(((props.schema as Record<string, unknown>)[FIXED] as string[]) ?? []);
    this.names = Object.keys(data).filter((k) => !fixed.has(k));
    // The fixed fields' names, set or not: an entry there would sit where
    // a field belongs, and be hidden from the list.
    this.taken = [...this.names, ...fixed];
    const entry = (props.schema as JsonSchema7).additionalProperties as JsonSchema7;
    if (entry !== this.entrySchema) {
      this.entrySchema = entry;
      this.entryUiSchema = isMap(entry)
        ? Generate.controlElement('#')
        : entry.type === 'object'
          ? objectLayout(entry)
          : Generate.uiSchema(entry, 'VerticalLayout', undefined, this.rootSchema);
    }
    // Each refused place as its segments, so a name holding a `.` stays
    // one name: `nas` is not at fault for a field of `nas.home`.
    const errors = this.jsonFormsService.getState()?.jsonforms?.core?.additionalErrors ?? [];
    const entries = (warning: boolean) =>
      new Set(
        errors
          .filter((e) => (e.keyword === WARNING_KEYWORD) === warning)
          .map((e) => segments(e.instancePath))
          .flatMap((s) => {
            const n = entryOf(s, this.propsPath);
            return n !== undefined && this.names.includes(n) ? [n] : [];
          }),
      );
    this.faulty = entries(false);
    const faulty = this.faulty;
    this.warned = new Set([...entries(true)].filter((n) => !faulty.has(n)));
    this.cd.markForCheck();
  }

  /** Whether it has a name to show; a whole section is drawn without one. */
  protected named(): boolean {
    return (this.label ?? '').replace(/\*/g, '').trim() !== '';
  }

  protected entryPath(name: string): string {
    return this.propsPath ? `${this.propsPath}.${name}` : name;
  }

  private update(f: (m: Record<string, unknown>) => Record<string, unknown>): void {
    this.jsonFormsService.updateCore(
      Actions.update(this.propsPath, (m: Record<string, unknown> | undefined) =>
        f({ ...(m ?? {}) }),
      ),
    );
  }

  protected async add(): Promise<void> {
    const name = await this.askName('Add', '');
    if (!name) return;
    const empty = this.entrySchema.type === 'object' ? {} : undefined;
    this.update((m) => ({ ...m, [name]: empty }));
  }

  protected async rename(from: string): Promise<void> {
    const to = await this.askName(`Rename ${realName(from)}`, from);
    if (!to || to === from) return;
    // Keep the order: the new name takes the old one's place.
    this.update((m) =>
      Object.fromEntries(Object.entries(m).map(([k, v]) => [k === from ? to : k, v])),
    );
  }

  protected async remove(name: string): Promise<void> {
    const ok = await firstValueFrom(
      this.dialog
        .open<ConfirmDialog, ConfirmData, boolean>(ConfirmDialog, {
          data: {
            title: `Remove ${realName(name)}?`,
            text: 'It goes when the change is applied; until then, Discard changes brings it back.',
            action: 'Remove',
          },
        })
        .afterClosed(),
    );
    if (!ok) return;
    this.update((m) => {
      delete m[name];
      return m;
    });
  }

  private async askName(title: string, name: string): Promise<string | undefined> {
    const answer = await firstValueFrom(
      this.dialog
        .open<NameDialog, NameData, string>(NameDialog, {
          data: { title, name: realName(name), taken: this.taken.map(realName) },
          width: '400px',
        })
        .afterClosed(),
    );
    return answer && formName(answer);
  }
}

export const mapControlTester: RankedTester = rankWith(
  5,
  schemaMatches((s) => isMap(s as JsonSchema7)),
);

/** A JSON Pointer's segments: `/networks/nas.home/mtu` → `networks`, `nas.home`, `mtu`. */
export function segments(pointer: string): string[] {
  return pointer
    .split('/')
    .slice(1)
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
}

/**
 * The entry of the map at `mapPath` (a JSON Forms path, names joined by
 * `.`) that a place is in: the segment after those that make up the path.
 */
export function entryOf(place: string[], mapPath: string): string | undefined {
  for (let m = 0; m < place.length; m++) {
    if (place.slice(0, m).join('.') === mapPath) return place[m];
  }
  return undefined;
}
