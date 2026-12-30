import { Service, inject } from '@angular/core';
import { MatDialog } from '@angular/material/dialog';
import { firstValueFrom } from 'rxjs';

import { CallFailed } from '../api/api-client';
import { ConfirmData, ConfirmDialog } from './confirm-dialog';

/** The peer a change was refused for, as it can't be reached; or nothing. */
function unreachablePeer(e: unknown): string | undefined {
  return e instanceof CallFailed && e.reply?.error === 'org.sparewall.Firewall.PeerUnreachable'
    ? e.reply.parameters.peer || 'The peer'
    : undefined;
}

/**
 * Changing a pair's configuration while its other node is down (#569), as
 * `--allow-diverge` does. The node refuses the change first, so this is
 * asked only when it matters, even if the peer went down a moment ago.
 */
@Service()
export class PeerDown {
  private readonly dialog = inject(MatDialog);

  /**
   * Make a change with `change`; refused for want of the peer, ask, and
   * make it on this node alone (`allow_diverge`). Nothing if declined.
   */
  async ask<T>(change: (alone: { allow_diverge?: true }) => Promise<T>): Promise<T | undefined> {
    try {
      return await change({});
    } catch (e) {
      const peer = unreachablePeer(e);
      if (!peer) throw e;
      const data: ConfirmData = {
        title: `${peer} can't be reached. Change this node only?`,
        text:
          `${peer} keeps its current configuration for now. Once this change is confirmed and ${peer} can be reached, it normally catches up by itself. ` +
          `If the pair has diverged instead, choose on the Status page which node's configuration to keep. ` +
          `A change to the sync link itself has to be made on ${peer} too.`,
        action: 'Change this node only',
      };
      const yes = await firstValueFrom(
        this.dialog
          .open<ConfirmDialog, ConfirmData, boolean>(ConfirmDialog, { data })
          .afterClosed(),
      );
      return yes ? await change({ allow_diverge: true }) : undefined;
    }
  }
}
