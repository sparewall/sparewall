import {
  Component,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  effect,
  inject,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { FormField, form, required, validate } from '@angular/forms/signals';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MAT_DIALOG_DATA, MatDialogModule, MatDialogRef } from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';

import { secretNameOk } from './references';
import { wireguardKey } from './wireguard-key';

export interface SecretData {
  /** Replacing this secret; absent to add one. */
  name?: string;
  /** The node is one of a pair: a secret is the cluster's unless asked. */
  pair: boolean;
  /** The settings that reference a secret of this name (`backup.credentials`). */
  usedBy?: (name: string) => string[];
}

/**
 * What a setting expects of its secret, where that's more than one line:
 * credentials are `KEY=value` lines (sparewalld's `credentials_env`).
 */
export function expectedFormat(paths: string[]): string | undefined {
  if (paths.some((p) => /^blocklists\..+\.credentials$/.test(p))) {
    return 'Two lines: USERNAME=… and PASSWORD=…';
  }
  if (paths.some((p) => /(^|\.)credentials$/.test(p))) {
    return 'One KEY=value per line, with the names the provider takes.';
  }
  return undefined;
}

export interface SecretResult {
  name: string;
  value: string;
  cluster: boolean;
}

/**
 * A secret's name and value: entered twice, never shown again. A value of
 * several lines (credentials, #391) is typed in a textarea, shown as it's
 * typed and entered once, or read from a file, unseen.
 */
@Component({
  selector: 'app-secret-dialog',
  imports: [
    FormField,
    MatButtonModule,
    MatCheckboxModule,
    MatDialogModule,
    MatFormFieldModule,
    MatInputModule,
  ],
  template: `
    <h2 mat-dialog-title>{{ data.name ? 'Replace ' + data.name : 'Add a secret' }}</h2>
    <form (submit)="done(); $event.preventDefault()" novalidate>
      <mat-dialog-content>
        @if (!data.name) {
          <mat-form-field>
            <mat-label>Name</mat-label>
            <input matInput autocomplete="off" cdkFocusInitial [formField]="secretForm.name" />
            <mat-hint>Settings reference it as secret:name.</mat-hint>
          </mat-form-field>
        }
        @if (format(); as f) {
          <p class="hint" data-testid="format">{{ f }}</p>
        }
        @if (generated()) {
          <p class="file" data-testid="generated">
            A new random key, in WireGuard’s format.
            <button matButton type="button" (click)="clearFile()">Clear</button>
          </p>
        } @else if (file(); as f) {
          <p class="file" data-testid="file">
            Read {{ f.name }}, {{ f.size }} bytes.
            <button matButton type="button" (click)="clearFile()">Clear</button>
          </p>
        } @else {
          <mat-checkbox [formField]="secretForm.lines"
            >Multi-line, shown as you type (or Shift+Enter)</mat-checkbox
          >
          @if (model().lines) {
            <mat-form-field>
              <mat-label>Value</mat-label>
              <textarea
                #area
                matInput
                rows="4"
                spellcheck="false"
                autocomplete="off"
                autocapitalize="off"
                [formField]="secretForm.value"
              ></textarea>
            </mat-form-field>
          } @else {
            <mat-form-field>
              <mat-label>Value</mat-label>
              <input
                matInput
                type="password"
                autocomplete="new-password"
                [formField]="secretForm.value"
                (keydown.shift.enter)="toLines($event)"
              />
            </mat-form-field>
            <mat-form-field>
              <mat-label>Value again</mat-label>
              <input
                matInput
                type="password"
                autocomplete="new-password"
                [formField]="secretForm.again"
                (keydown.shift.enter)="toLines($event)"
              />
            </mat-form-field>
          }
        }
        <p>
          <button matButton type="button" (click)="generate()" data-testid="generate">
            Generate a WireGuard key
          </button>
          <button matButton type="button" (click)="picker.click()">Read from a file…</button>
          <input #picker type="file" hidden (change)="readFile(picker)" data-testid="picker" />
        </p>
        @if (data.pair) {
          <mat-checkbox [formField]="secretForm.cluster">The pair's, on both nodes</mat-checkbox>
        }
        <p class="hint">
          It can't be read back, by anyone.
          @if (data.name) {
            Replacing it gives it a new version.
          }
        </p>
        @for (f of [secretForm.name, secretForm.value, secretForm.again]; track $index) {
          @if (f().dirty() && f().errors()[0]; as e) {
            <p class="error" role="alert">{{ e.message }}</p>
          }
        }
      </mat-dialog-content>
      <mat-dialog-actions align="end">
        <button matButton type="button" mat-dialog-close>Cancel</button>
        <button matButton="filled" type="submit" [disabled]="secretForm().invalid()">
          {{ data.name ? 'Replace' : 'Add' }}
        </button>
      </mat-dialog-actions>
    </form>
  `,
  styles: `
    mat-form-field {
      width: 100%;
    }
    .hint {
      color: var(--mat-sys-on-surface-variant);
      font: var(--mat-sys-body-small);
    }
    .file {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .error {
      color: var(--mat-sys-error);
      font: var(--mat-sys-body-small);
    }
  `,
})
export class SecretDialog {
  protected readonly data = inject<SecretData>(MAT_DIALOG_DATA);
  private readonly ref = inject(MatDialogRef<SecretDialog, SecretResult>);
  protected readonly model = signal({
    name: this.data.name ?? '',
    value: '',
    again: '',
    cluster: true,
    lines: false,
  });
  /** A value read from a file: its name and size, never its text. */
  protected readonly file = signal<{ name: string; size: number } | undefined>(undefined);
  /** The value is a key made here, for a VPN peer's preshared key (#498). */
  protected readonly generated = signal(false);
  protected readonly format = computed(() =>
    expectedFormat(this.data.usedBy?.(this.model().name.trim()) ?? []),
  );
  protected readonly secretForm = form(this.model, (p) => {
    required(p.name, { message: 'Give the secret a name.' });
    validate(p.name, ({ value }) =>
      secretNameOk(value().trim())
        ? undefined
        : {
            kind: 'name',
            message: 'Up to 64 letters, digits, ., _ and -, starting with a letter or digit.',
          },
    );
    required(p.value, { message: 'Enter the value.' });
    // Typed twice only when it's hidden as it's typed.
    validate(p.again, ({ value, valueOf }) =>
      valueOf(p.lines) || this.file() || this.generated() || value() === valueOf(p.value)
        ? undefined
        : { kind: 'differ', message: 'The values differ.' },
    );
  });

  constructor() {
    // Credentials take several lines: switch there once, when a setting
    // first says so and nothing is typed yet. After that the choice is
    // the user's.
    let switched = false;
    effect(() => {
      if (switched || !this.format()) return;
      untracked(() => {
        const m = this.model();
        if (!m.value && !this.file()) {
          switched = true;
          if (!m.lines) this.model.update((x) => ({ ...x, lines: true }));
        }
      });
    });
  }

  private readonly injector = inject(Injector);
  private readonly area = viewChild<ElementRef<HTMLTextAreaElement>>('area');

  /**
   * Shift+Enter in the hidden value starts the next line: several lines,
   * with what's typed so far and a newline, the cursor at its end.
   */
  protected toLines(event: Event): void {
    // Not while an input method composes: Enter is the IME's there.
    const k = event as KeyboardEvent;
    if (k.isComposing || k.keyCode === 229) return;
    event.preventDefault();
    this.model.update((m) => ({ ...m, lines: true, value: m.value + '\n', again: '' }));
    afterNextRender(
      () => {
        const a = this.area()?.nativeElement;
        if (!a) return;
        a.focus();
        a.setSelectionRange(a.value.length, a.value.length);
      },
      { injector: this.injector },
    );
  }

  protected async readFile(input: HTMLInputElement): Promise<void> {
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    const text = await f.text();
    this.generated.set(false);
    this.file.set({ name: f.name, size: f.size });
    this.model.update((m) => ({ ...m, value: text, again: text }));
  }

  /** A new random key as the value, never shown. */
  protected generate(): void {
    const key = wireguardKey();
    this.file.set(undefined);
    this.generated.set(true);
    this.model.update((m) => ({ ...m, lines: false, value: key, again: key }));
  }

  protected clearFile(): void {
    this.file.set(undefined);
    this.generated.set(false);
    this.model.update((m) => ({ ...m, value: '', again: '' }));
  }

  protected done(): void {
    if (this.secretForm().invalid()) return;
    const { name, value, cluster } = this.model();
    this.ref.close({ name: name.trim(), value, cluster: !this.data.pair || cluster });
  }
}
