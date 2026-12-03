import { DestroyRef, Directive, ElementRef, afterNextRender, inject } from '@angular/core';

/** The keyword a warning's JSON Forms error carries (#375). */
export const WARNING_KEYWORD = 'sparewall-warning';
/** What a warning's message starts with on its field. */
export const WARNING_PREFIX = 'Warning: ';

/**
 * Draws the fields whose only messages are the node's warnings (#375) in
 * the warning style rather than as errors. JSON Forms shows every error
 * it is given the same way, so this watches the form and marks each
 * field (`.sw-warning`) whose messages all start with the warning
 * prefix; one with an error as well stays an error.
 */
@Directive({ selector: '[appWarningFields]' })
export class WarningFields {
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);

  constructor() {
    const destroy = inject(DestroyRef);
    afterNextRender(() => {
      const root = this.host.nativeElement;
      const observer = new MutationObserver(() => markWarnings(root));
      observer.observe(root, { subtree: true, childList: true, characterData: true });
      markWarnings(root);
      destroy.onDestroy(() => observer.disconnect());
    });
  }
}

/** Mark each field under `root` whose messages are all warnings. */
export function markWarnings(root: HTMLElement): void {
  for (const field of root.querySelectorAll<HTMLElement>('mat-form-field, .boolean-control')) {
    const lines = Array.from(field.querySelectorAll('mat-error'))
      .flatMap((e) => (e.textContent ?? '').split('\n'))
      .map((l) => l.trim())
      .filter((l) => l !== '');
    const warned = lines.length > 0 && lines.every((l) => l.startsWith(WARNING_PREFIX));
    if (field.classList.contains('sw-warning') !== warned) {
      field.classList.toggle('sw-warning', warned);
    }
  }
}
