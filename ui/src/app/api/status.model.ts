// The parts of Firewall.Status, as the API describes them
// (docs/api/openapi.json).

import { Schemas } from './api.model';

export type SyncState = Schemas['Status.Sync'];

/** The background update check (#188): the status reply's `update`. */
export type UpdateState = Schemas['Status.Update'];

export type HealthState = Schemas['Status.Health'];

/** An address or prefix, with the seconds left of its lifetimes (absent: forever). */
export type Lifetimed = Schemas['Status.Lifetimed'];
