import {
  formatMatch,
  formatObject,
  formatUnion,
  parseMatch,
  parseObject,
  parseUnion,
} from './union-text';

describe('match text', () => {
  it('shows each kind of value as it is', () => {
    expect(formatMatch(22)).toBe('22');
    expect(formatMatch('8000-8100')).toBe('8000-8100');
    expect(formatMatch('@web')).toBe('@web');
    expect(formatMatch([22, '8000-8100', '@web'])).toBe('22, 8000-8100, @web');
    expect(formatMatch(undefined)).toBe('');
  });

  it('reads numbers as numbers, the rest as strings, lists as lists', () => {
    expect(parseMatch('22')).toBe(22);
    expect(parseMatch(' 8000-8100 ')).toBe('8000-8100');
    expect(parseMatch('192.0.2.0/24')).toBe('192.0.2.0/24');
    expect(parseMatch('22, 8000-8100,@web')).toEqual([22, '8000-8100', '@web']);
    expect(parseMatch('  ')).toBeUndefined();
  });

  it('round-trips every branch', () => {
    for (const v of [443, '@admin_nets', '2001:db8::/32', [22, 443], ['10.0.0.0/8', '@lab']]) {
      expect(parseMatch(formatMatch(v))).toEqual(v);
    }
  });
});

describe('union text', () => {
  it('shows names as text and the rest as JSON', () => {
    expect(formatUnion('masquerade')).toBe('masquerade');
    expect(formatUnion({ snat: '203.0.113.5' })).toBe('{"snat":"203.0.113.5"}');
  });

  it("reads a network's gateway: one address, or one per node", () => {
    expect(parseUnion(' 10.0.99.1 ')).toEqual({ value: '10.0.99.1' });
    const each = { fw1: '10.0.99.1', fw2: '10.0.99.254' };
    expect(parseUnion(formatUnion(each))).toEqual({ value: each });
    expect(parseUnion('22')).toEqual({ value: 22 });
  });

  it("reads a DNS record's addresses, or its alias", () => {
    expect(parseUnion('2001:db8::21')).toEqual({ value: '2001:db8::21' });
    expect(parseUnion('::1')).toEqual({ value: '::1' });
    for (const v of [['192.0.2.21', '2001:db8::21'], ['192.0.2.21'], { alias: 'web' }]) {
      expect(parseUnion(formatUnion(v))).toEqual({ value: v });
    }
    expect(formatUnion(['192.0.2.21', '2001:db8::21'])).toBe('192.0.2.21, 2001:db8::21');
  });

  it('reads JSON and plain names, and refuses broken JSON', () => {
    expect(parseUnion('masquerade')).toEqual({ value: 'masquerade' });
    expect(parseUnion('{"snat": "203.0.113.5"}')).toEqual({ value: { snat: '203.0.113.5' } });
    expect(parseUnion('{"snat": ')).toEqual({ error: 'Not valid JSON.' });
    expect(parseUnion('')).toEqual({ value: undefined });
  });
});

describe('object text', () => {
  it('shows an object as indented JSON, and nothing for none', () => {
    expect(formatObject({ 'renew-timer': 900 })).toBe('{\n  "renew-timer": 900\n}');
    expect(formatObject(undefined)).toBe('');
  });

  it('reads an object back, and refuses anything else', () => {
    const v = { server: { 'cache-min-ttl': 60 }, 'forward-zone': [{ name: 'corp.' }] };
    expect(parseObject(formatObject(v))).toEqual({ value: v });
    expect(parseObject('  ')).toEqual({ value: undefined });
    expect(parseObject('{')).toEqual({ error: 'Not valid JSON.' });
    for (const t of ['[]', '3', '"x"', 'null']) {
      expect('error' in parseObject(t)).toBe(true);
    }
  });
});
