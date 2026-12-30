import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MAT_DIALOG_DATA, MatDialogModule, MatDialogRef } from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { JsonFormsModule } from '@jsonforms/angular';
import { JsonSchema7, UISchemaElement } from '@jsonforms/core';

import { fromForm, toForm } from '../config/form-names';
import { objectLayout } from '../config/layout';
import { noEvalAjv } from '../config/no-eval-ajv';
import { configRenderers } from '../config/renderers';
import { Device, NAME } from './device-list';

export interface DeviceData {
  /** The device's name now; none for a new one. */
  name?: string;
  /** A new device's suggested name. */
  suggested?: string;
  device: Device;
  schema: JsonSchema7;
  /** Names a device can't take: other devices', and objects'. */
  taken: string[];
  readonly: boolean;
}

/** What the dialog decided: a device (perhaps renamed), its removal, or nothing. */
export type DeviceResult = { name: string; device: Device } | { remove: true };

/** One device: its name, and what identifies it, in the form built from its schema. */
@Component({
  selector: 'app-device-dialog',
  imports: [
    FormsModule,
    JsonFormsModule,
    MatButtonModule,
    MatDialogModule,
    MatFormFieldModule,
    MatInputModule,
  ],
  template: `
    <h2 mat-dialog-title>{{ data.name ?? 'New device' }}</h2>
    <mat-dialog-content>
      <mat-form-field class="name">
        <mat-label>Name</mat-label>
        <input
          matInput
          [ngModel]="name()"
          (ngModelChange)="name.set($event)"
          [readonly]="data.readonly"
          required
        />
        <mat-hint>Rules name it as &#64;{{ name() || '…' }}</mat-hint>
      </mat-form-field>
      @if (nameProblem(); as p) {
        <p class="problem" role="alert">{{ p }}</p>
      }
      <jsonforms
        [data]="toForm(device())"
        [schema]="data.schema"
        [uischema]="uischema"
        [renderers]="renderers"
        [ajv]="ajv"
        [readonly]="data.readonly"
        [config]="formConfig"
        validationMode="NoValidation"
        (dataChange)="device.set(fromForm($event))"
      />
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      @if (data.name && !data.readonly) {
        <button matButton class="remove" (click)="remove()">Remove device</button>
      }
      <span class="spacer"></span>
      <button matButton mat-dialog-close>{{ data.readonly ? 'Close' : 'Cancel' }}</button>
      @if (!data.readonly) {
        <button matButton="filled" [disabled]="!!nameProblem()" (click)="keep()">OK</button>
      }
    </mat-dialog-actions>
  `,
  styles: `
    .name {
      width: 100%;
    }
    .problem {
      color: var(--mat-sys-error);
      margin-top: 0;
    }
    .spacer {
      flex: 1;
    }
    .remove {
      color: var(--mat-sys-error);
    }
  `,
})
export class DeviceDialog {
  protected readonly data = inject<DeviceData>(MAT_DIALOG_DATA);
  private readonly ref = inject(MatDialogRef<DeviceDialog, DeviceResult>);
  protected readonly ajv = noEvalAjv;
  protected readonly renderers = configRenderers;
  protected readonly formConfig = { showUnfocusedDescription: true };
  protected readonly uischema: UISchemaElement = objectLayout(this.data.schema);
  protected readonly name = signal(this.data.name ?? this.data.suggested ?? '');
  protected readonly device = signal<Device>(structuredClone(this.data.device));
  protected readonly nameProblem = computed(() => {
    const n = this.name();
    if (!NAME.test(n)) return 'Up to 32 lower-case letters, digits and -, starting with a letter.';
    if (n !== this.data.name && this.data.taken.includes(n)) {
      return `${n} is taken: a device or an object has that name.`;
    }
    return undefined;
  });

  protected readonly toForm = toForm<Device>;
  protected readonly fromForm = fromForm<Device>;

  protected keep(): void {
    if (this.nameProblem()) return;
    this.ref.close({ name: this.name(), device: this.device() });
  }

  protected remove(): void {
    this.ref.close({ remove: true });
  }
}
