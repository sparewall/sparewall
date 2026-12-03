import { Schemas } from '../../api/api.model';

export type Document = Schemas['Document'];
export type Device = Schemas['Document.Device'];
export type DeviceState = Schemas['org.sparewall.Diagnostics.DeviceState'];
export type Discovered = Schemas['org.sparewall.Diagnostics.DiscoveredDevice'];

/** A device's name, as validation takes it. */
export const NAME = /^[a-z][a-z0-9-]{0,31}$/;

/**
 * A name for something discovered, from its hostname (or its MAC), not
 * taken by a device or an object (they share `@<name>`).
 */
export function suggestName(d: Discovered, doc: Document): string {
  const taken = new Set([...Object.keys(doc.devices ?? {}), ...Object.keys(doc.objects ?? {})]);
  let base = (d.hostname ?? '')
    .toLowerCase()
    .split('.')[0]
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[^a-z]+/, '')
    .replace(/-+$/, '')
    .slice(0, 32)
    .replace(/-+$/, '');
  if (!NAME.test(base)) base = `device-${d.mac.replace(/:/g, '').slice(-6)}`;
  if (!taken.has(base)) return base;
  for (let n = 2; ; n++) {
    const s = `-${n}`;
    const name = base.slice(0, 32 - s.length).replace(/-+$/, '') + s;
    if (!taken.has(name)) return name;
  }
}

/** A device for something discovered: its reservation, or else its MAC. */
export function deviceFor(d: Discovered): Device {
  return d.reservation ? { reservation: d.reservation } : { mac: [d.mac] };
}

/**
 * The device a discovered MAC may have been before it changed (a phone's
 * random MAC reset): an unnamed MAC whose hostname gives an existing
 * device's name.
 */
export function maybeWas(d: Discovered, doc: Document): string | undefined {
  if (!d.hostname || namedBy(doc, d.mac, d.reservation)) return undefined;
  const name = d.hostname.toLowerCase().split('.')[0];
  return doc.devices && name in doc.devices ? name : undefined;
}

/** The document with a device set, renamed or (`undefined`) removed. */
export function withDevice(
  doc: Document,
  name: string,
  device: Device | undefined,
  was?: string,
): Document {
  const next = structuredClone(doc);
  const all = { ...(next.devices ?? {}) };
  if (was !== undefined && was !== name) delete all[was];
  if (device) all[name] = device;
  else delete all[name];
  next.devices = all;
  return next;
}

/** The document with a MAC added to a device (one whose MAC changed). */
export function withMac(doc: Document, name: string, mac: string): Document {
  const d = doc.devices?.[name];
  if (!d) return doc;
  const macs = [...(d.mac ?? [])];
  if (!macs.includes(mac)) macs.push(mac);
  return withDevice(doc, name, { ...d, mac: macs });
}

/** A reservation's MAC (`<network>/<name>`), lower case, from the document. */
export function reservationMac(doc: Document, reservation: string): string | undefined {
  const [net, name] = reservation.split('/');
  const n = doc.dhcp?.[net] as Schemas['Document.DhcpNetwork'] | undefined;
  return n?.reservations?.[name]?.mac?.toLowerCase();
}

/**
 * The device that names a MAC in `doc` (the draft, not the node's
 * configuration): by one of its MACs, or its reservation's.
 */
export function namedBy(
  doc: Document,
  mac: string,
  reservation?: string | null,
): string | undefined {
  const m = mac.toLowerCase();
  for (const [name, d] of Object.entries(doc.devices ?? {})) {
    if (d.mac?.some((x) => x.toLowerCase() === m)) return name;
    if (
      d.reservation &&
      (d.reservation === reservation || reservationMac(doc, d.reservation) === m)
    ) {
      return name;
    }
  }
  return undefined;
}

/** What identifies a device, in words. */
export function identifiedBy(d: Device): string[] {
  return [
    ...(d.mac ?? []),
    ...(d.reservation ? [`reservation ${d.reservation}`] : []),
    ...(d.addresses ?? []),
  ];
}

/** A device's cap one way, with its recent rate (bits per second). */
export interface CapUse {
  dir: 'down' | 'up';
  label: string;
  cap: number;
  rate: number | null;
}

/** A device's caps (#330), downloads first, each with its recent rate. */
export function capUses(s: DeviceState | undefined): CapUse[] {
  if (!s) return [];
  const out: CapUse[] = [];
  if (s.cap_down != null)
    out.push({ dir: 'down', label: 'Down', cap: s.cap_down, rate: s.rate_down ?? null });
  if (s.cap_up != null)
    out.push({ dir: 'up', label: 'Up', cap: s.cap_up, rate: s.rate_up ?? null });
  return out;
}
