import {
  DeviceState,
  Discovered,
  Document,
  capUses,
  deviceFor,
  identifiedBy,
  maybeWas,
  namedBy,
  suggestName,
  withDevice,
  withMac,
} from './device-list';

const doc = (): Document =>
  ({
    schema: 9,
    devices: { tv: { mac: ['aa:bb:cc:dd:ee:01'] } },
    objects: { nas: { type: 'ipv4', addresses: ['192.0.2.9'] } },
  }) as unknown as Document;

const seen = (x: Partial<Discovered>): Discovered => ({
  mac: 'aa:bb:cc:dd:ee:99',
  ipv4: [],
  ipv6: [],
  sources: ['lease'],
  ...x,
});

describe('device list', () => {
  it('suggests a valid name from the hostname, not one taken', () => {
    expect(suggestName(seen({ hostname: 'Kids-iPad.lan' }), doc())).toBe('kids-ipad');
    expect(suggestName(seen({ hostname: '2nd Floor_Printer' }), doc())).toBe('nd-floor-printer');
    // Taken by a device, or an object: they share @name.
    expect(suggestName(seen({ hostname: 'TV' }), doc())).toBe('tv-2');
    expect(suggestName(seen({ hostname: 'nas' }), doc())).toBe('nas-2');
    // No hostname, or nothing usable: from the MAC.
    expect(suggestName(seen({}), doc())).toBe('device-ddee99');
    expect(suggestName(seen({ hostname: '1234' }), doc())).toBe('device-ddee99');
    const long = suggestName(seen({ hostname: 'a'.repeat(40) }), doc());
    expect(long).toBe('a'.repeat(32));
  });

  it('takes the reservation when there is one, else the MAC', () => {
    expect(deviceFor(seen({ reservation: 'lan/tv' }))).toEqual({ reservation: 'lan/tv' });
    expect(deviceFor(seen({}))).toEqual({ mac: ['aa:bb:cc:dd:ee:99'] });
  });

  it('notices an unnamed MAC under an existing device name', () => {
    expect(maybeWas(seen({ hostname: 'TV.lan' }), doc())).toBe('tv');
    expect(maybeWas(seen({ hostname: 'TV', mac: 'aa:bb:cc:dd:ee:01' }), doc())).toBeUndefined();
    expect(maybeWas(seen({ hostname: 'other' }), doc())).toBeUndefined();
  });

  it('sets, renames, removes and extends devices without touching the input', () => {
    const d = doc();
    expect(withDevice(d, 'tablet', { mac: ['x'] }).devices).toEqual({
      tv: { mac: ['aa:bb:cc:dd:ee:01'] },
      tablet: { mac: ['x'] },
    });
    expect(Object.keys(withDevice(d, 'telly', { mac: ['y'] }, 'tv').devices!)).toEqual(['telly']);
    expect(withDevice(d, 'tv', undefined).devices).toEqual({});
    expect(withMac(d, 'tv', 'aa:bb:cc:dd:ee:99').devices!['tv'].mac).toEqual([
      'aa:bb:cc:dd:ee:01',
      'aa:bb:cc:dd:ee:99',
    ]);
    expect(withMac(d, 'tv', 'aa:bb:cc:dd:ee:01').devices!['tv'].mac).toHaveLength(1);
    expect(d.devices).toEqual({ tv: { mac: ['aa:bb:cc:dd:ee:01'] } });
  });

  it('names a MAC from the draft: its MACs, any case, or its reservation', () => {
    const d = {
      ...doc(),
      dhcp: {
        lan: { reservations: { printer: { mac: 'AA:BB:CC:DD:EE:07', address: '192.0.2.7' } } },
      },
      devices: { tv: { mac: ['AA:BB:CC:DD:EE:01'] }, printer: { reservation: 'lan/printer' } },
    } as unknown as Document;
    expect(namedBy(d, 'aa:bb:cc:dd:ee:01')).toBe('tv');
    expect(namedBy(d, 'aa:bb:cc:dd:ee:07')).toBe('printer');
    expect(namedBy(d, 'aa:bb:cc:dd:ee:99', 'lan/printer')).toBe('printer');
    expect(namedBy(d, 'aa:bb:cc:dd:ee:99')).toBeUndefined();
    // Removed in the draft: no longer named, whatever the node says.
    expect(namedBy(withDevice(d, 'tv', undefined), 'aa:bb:cc:dd:ee:01')).toBeUndefined();
  });

  it('says what identifies a device', () => {
    expect(identifiedBy({ mac: ['m'], reservation: 'lan/tv', addresses: ['192.0.2.1'] })).toEqual([
      'm',
      'reservation lan/tv',
      '192.0.2.1',
    ]);
  });

  it("lists a device's caps, downloads first, each with its rate if measured", () => {
    const st = (x: Partial<DeviceState>): DeviceState => ({
      name: 'tv',
      macs: [],
      fixed: [],
      learned: [],
      full: false,
      ...x,
    });
    expect(capUses(undefined)).toEqual([]);
    expect(capUses(st({}))).toEqual([]);
    expect(capUses(st({ cap_up: 5e6, cap_down: 2e7, rate_down: 1.2e6 }))).toEqual([
      { dir: 'down', label: 'Down', cap: 2e7, rate: 1.2e6 },
      { dir: 'up', label: 'Up', cap: 5e6, rate: null },
    ]);
  });
});
