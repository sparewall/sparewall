import { Service, inject } from '@angular/core';
import { MatDialog } from '@angular/material/dialog';
import { MatSnackBar } from '@angular/material/snack-bar';
import { firstValueFrom } from 'rxjs';

import { ApiClient, CallFailed } from '../../api/api-client';
import { Reply, Schemas } from '../../api/api.model';
import { PeerDown } from '../../shared/peer-down';
import { ReviewChange, ReviewData } from './review-change';

type Document = Schemas['Document'];

/** A refusal's reason that has a place in the document (#305). */
export interface FieldIssue {
  /** An RFC 6901 JSON Pointer into the document, e.g. `/networks/lan/mtu`. */
  pointer: string;
  message: string;
}

/** A warning as the dry run lists it, with the place it concerns (#375). */
export interface WarningPlace extends FieldIssue {
  /** The warning's line, as the dry run and `Validate` both give it. */
  text: string;
}

/**
 * How a review ended: applied, cancelled, or refused with the node's
 * reasons, every one as a line and those with a place also as `issues`.
 * Not applied, it also has the draft's warnings that have a place, and,
 * when the review was left to see one, that place (`show`, a pointer).
 */
export type Outcome =
  | { applied: true }
  | {
      applied: false;
      problems: string[];
      issues: FieldIssue[];
      warnings?: FieldIssue[];
      show?: string;
    };

/**
 * Applying an edited document, wherever it was edited (the editor, the
 * policy matrix): the node's dry run first, shown for review with the
 * window to confirm in, then the apply itself on the same base generation.
 */
@Service()
export class ConfigChanges {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);
  private readonly peerDown = inject(PeerDown);

  /**
   * `applying` is called with true once the review is accepted, just
   * before the apply, and with false if the node refuses it. With `canShow`, each warning with a place links to it: the
   * review ends with that place, for the editor to show.
   */
  async review(
    draft: Document,
    base: number,
    applying?: (now: boolean) => void,
    canShow = false,
  ): Promise<Outcome> {
    let warnings: WarningPlace[] = [];
    try {
      const [preview, places] = await Promise.all([
        this.api.call('org.sparewall.Firewall.Apply', {
          config: draft,
          base,
          dry_run: true,
        }),
        this.warningPlaces(draft),
      ]);
      warnings = places;
      const data: ReviewData = { preview, base, places: canShow ? places : [] };
      const closed = await firstValueFrom(
        this.dialog.open(ReviewChange, { data, width: '640px' }).afterClosed(),
      );
      const kept = warnings.map(({ pointer, message }) => ({ pointer, message }));
      if (closed === undefined || typeof closed === 'object') {
        return {
          applied: false,
          problems: [],
          issues: [],
          warnings: kept,
          ...(closed ? { show: closed.show } : {}),
        };
      }
      const confirmSeconds = closed;
      const r = await this.peerDown.ask(async (alone) => {
        applying?.(true);
        try {
          return await this.api.call('org.sparewall.Firewall.Apply', {
            config: draft,
            base,
            confirm_seconds: confirmSeconds,
            ...alone,
          });
        } catch (e) {
          applying?.(false);
          throw e;
        }
      });
      if (!r) return { applied: false, problems: [], issues: [], warnings: kept };
      this.snack.open(
        r.confirm_seconds
          ? `Generation ${r.generation.id} applied: confirm it within ${r.confirm_seconds} s, or it reverts.`
          : `Generation ${r.generation.id} applied.`,
        undefined,
        { duration: 6000 },
      );
      return { applied: true };
    } catch (e) {
      return { applied: false, problems: problems(e), issues: issues(e), warnings: [] };
    }
  }

  /** The draft's warnings with their places; none from a node before 0.8.0. */
  private async warningPlaces(draft: Document): Promise<WarningPlace[]> {
    try {
      return warningPlaces(
        await this.api.call('org.sparewall.Firewall.Validate', { config: draft }),
      );
    } catch {
      // The dry run says why, if the draft is refused.
      return [];
    }
  }
}

/**
 * `Validate`'s warnings with a place: its `issues` are its `warnings`,
 * in the same order, each with its place (#305).
 */
export function warningPlaces(r: Reply<'org.sparewall.Firewall.Validate'>): WarningPlace[] {
  const issues = r.issues ?? [];
  return r.warnings.flatMap((text, i) => {
    const pointer = issues[i]?.pointer;
    return pointer ? [{ text, pointer, message: issues[i].message }] : [];
  });
}

/** The reasons with a place in the document; none from nodes before 0.8.0. */
export function issues(e: unknown): FieldIssue[] {
  if (e instanceof CallFailed && e.reply?.error === 'org.sparewall.Firewall.ValidationFailed') {
    return (e.reply.parameters.issues ?? []).flatMap((i) =>
      i.pointer ? [{ pointer: i.pointer, message: i.message }] : [],
    );
  }
  return [];
}

function problems(e: unknown): string[] {
  if (e instanceof CallFailed && e.reply?.error === 'org.sparewall.Firewall.ValidationFailed') {
    return e.reply.parameters.errors;
  }
  if (e instanceof CallFailed && e.status === 409) {
    return [
      `${e.message.replace(/\.?$/, '.')} Discard your changes to start again from the current configuration.`,
    ];
  }
  return [e instanceof CallFailed ? e.message : 'Applying failed.'];
}
