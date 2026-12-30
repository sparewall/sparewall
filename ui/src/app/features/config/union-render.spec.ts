import { Component, input, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { JsonFormsModule } from '@jsonforms/angular';
import { JsonSchema7, UISchemaElement, ValidateFunctionCondition } from '@jsonforms/core';

import openapi from '../../../../../docs/api/openapi.json';
import { documentSchema } from './form-schema';
import { formName } from './form-names';
import { objectLayout } from './layout';
import { noEvalAjv } from './no-eval-ajv';
import { configRenderers } from './renderers';

// The real document schema, as the page gets it.
const doc = documentSchema(openapi as never);
const entry = (section: string) => doc.properties![section].additionalProperties as JsonSchema7;
const ruleSchema = entry('policy').properties!['rules'].additionalProperties as JsonSchema7;
const policySchema = entry('policy');
const rawSchema = entry('raw');

@Component({
  imports: [JsonFormsModule],
  template: `
    <jsonforms
      [data]="data()"
      [schema]="schema()"
      [uischema]="uischema()"
      [renderers]="renderers"
      [ajv]="ajv"
      validationMode="NoValidation"
      (dataChange)="changed.set($event)"
    />
  `,
})
class Host {
  readonly data = input.required<unknown>();
  readonly schema = input.required<JsonSchema7>();
  readonly uischema = input.required<UISchemaElement>();
  readonly renderers = configRenderers;
  readonly ajv = noEvalAjv;
  readonly changed = signal<unknown>(undefined);
}

async function render(schema: JsonSchema7, data: unknown) {
  const fixture = TestBed.createComponent(Host);
  fixture.componentRef.setInput('schema', schema);
  fixture.componentRef.setInput('uischema', objectLayout(schema));
  fixture.componentRef.setInput('data', structuredClone(data));
  await fixture.whenStable();
  const el = fixture.nativeElement as HTMLElement;
  const field = (label: string) =>
    [...el.querySelectorAll('mat-form-field')]
      // A required field's label ends in '*'.
      .find((f) => f.querySelector('mat-label')?.textContent?.trim().replace(/\*$/, '') === label)
      ?.querySelector('input, textarea') as HTMLInputElement;
  const edit = async (label: string, text: string) => {
    const i = field(label);
    i.value = text;
    i.dispatchEvent(new Event('change'));
    await fixture.whenStable();
  };
  /** The data as the form has it now: its last change, or what it was given. */
  const now = () => fixture.componentInstance.changed() ?? data;
  return { el, field, edit, now };
}

describe('the form with unions', () => {
  it("edits a network's gateway, as one address or one per node", async () => {
    const { field, edit, now } = await render(entry('networks'), {
      port: 'eth0',
      role: 'management',
      gateway: '10.0.99.1',
    });
    expect(field('Gateway').value).toBe('10.0.99.1');
    await edit('Gateway', '{"fw1": "10.0.99.1", "fw2": "10.0.99.254"}');
    expect(now()).toMatchObject({ gateway: { fw1: '10.0.99.1', fw2: '10.0.99.254' } });
    await edit('Gateway', '10.0.99.254');
    expect(now()).toMatchObject({ gateway: '10.0.99.254' });
  });

  it('edits a DNS name as addresses or an alias', async () => {
    const dns = doc.properties!['dns'] as JsonSchema7;
    const data = {
      enabled: true,
      records: { nas: '192.0.2.20', web: ['192.0.2.21', '2001:db8::21'], www: { alias: 'web' } },
    };
    const { el, now } = await render(dns, data);
    const entry = async (name: string) => {
      const panel = el.querySelector(`[data-entry="${name}"]`)!;
      (panel.querySelector('mat-expansion-panel-header') as HTMLElement).click();
      await new Promise((r) => setTimeout(r));
      return [...panel.querySelectorAll('input')];
    };
    const [nas, web, www] = [await entry('nas'), await entry('web'), await entry('www')];
    expect([nas, web, www].map((i) => i.map((x) => x.value))).toEqual([
      ['192.0.2.20'],
      ['192.0.2.21, 2001:db8::21'],
      ['{"alias":"web"}'],
    ]);
    nas[0].value = '192.0.2.20, 2001:db8::20';
    nas[0].dispatchEvent(new Event('change'));
    expect(now()).toMatchObject({
      records: { ...data.records, nas: ['192.0.2.20', '2001:db8::20'] },
    });
  });

  const rule = {
    order: 100,
    proto: 'tcp',
    dport: [22, '8000-8100'],
    sport: 1024,
    src: '@admin_nets',
    dst: '192.0.2.0/24',
    action: 'accept',
  };

  it('shows each match branch as text and leaves the data untouched', async () => {
    const f = await render(ruleSchema, rule);
    expect(f.field('Destination port').value).toBe('22, 8000-8100');
    expect(f.field('Source port').value).toBe('1024');
    expect(f.field('Source').value).toBe('@admin_nets');
    expect(f.field('Destination').value).toBe('192.0.2.0/24');
    expect(f.now()).toEqual(rule);
  });

  it('changes only the field edited, to the type its text says', async () => {
    const f = await render(ruleSchema, rule);
    await f.edit('Destination port', '443');
    expect(f.now()).toEqual({ ...rule, dport: 443 });
    await f.edit('Source', '10.0.0.0/8, @lab');
    expect(f.now()).toEqual({ ...rule, dport: 443, src: ['10.0.0.0/8', '@lab'] });
  });

  it('gives names in typed JSON as the form has them (#641)', async () => {
    const f = await render(entry('networks'), { port: 'eth0', role: 'management' });
    await f.edit('Gateway', '{"fw.one": "10.0.99.1"}');
    expect(f.now()).toMatchObject({ gateway: { [formName('fw.one')]: '10.0.99.1' } });
    expect(f.field('Gateway').value).toBe('{"fw.one":"10.0.99.1"}');
  });

  it('edits a policy NAT either way, and refuses broken JSON', async () => {
    const policy = { action: 'accept', nat: 'masquerade' };
    const f = await render(policySchema, policy);
    expect(f.field('NAT').value).toBe('masquerade');
    expect(f.now()).toEqual(policy);
    await f.edit('NAT', '{"snat": "203.0.113.5"}');
    expect(f.now()).toEqual({ ...policy, nat: { snat: '203.0.113.5' } });
    await f.edit('NAT', '{"snat": ');
    expect(f.el.textContent).toContain('Not valid JSON.');
    expect(f.now()).toEqual({ ...policy, nat: { snat: '203.0.113.5' } });
  });

  it("shows a raw statement's place as JSON, untouched", async () => {
    const raw = { at: { hook: 'input' }, nft: 'tcp dport 23 drop' };
    const f = await render(rawSchema, raw);
    expect(f.field('At').value).toBe('{"hook":"input"}');
    expect(f.now()).toEqual(raw);
  });
});

describe('provider options', () => {
  const schema = doc.properties!['provider_options'] as JsonSchema7;
  const opts = { kea: { 'option-def': [{ name: 'tftp', code: 150, type: 'ipv4-address' }] } };

  it("shows each provider's options as JSON, untouched", async () => {
    const f = await render(schema, opts);
    expect(JSON.parse(f.field('Kea').value)).toEqual(opts.kea);
    expect(f.field('Unbound').value).toBe('');
    expect(f.now()).toEqual(opts);
  });

  it('reads JSON back, and refuses what is not an object', async () => {
    const f = await render(schema, opts);
    await f.edit('Unbound', '{"server": {"cache-min-ttl": 60}}');
    expect(f.now()).toEqual({ ...opts, unbound: { server: { 'cache-min-ttl': 60 } } });
    await f.edit('Kea', '[1]');
    expect(f.el.textContent).toContain('Must be a JSON object');
    expect((f.now() as typeof opts).kea).toEqual(opts.kea);
  });
});

describe("a network's IPv6, by mode", () => {
  const ipv6 = entry('networks').properties!['ipv6'] as JsonSchema7;

  it('shows each field in the modes and on the networks the schema says', () => {
    // Where each field shows, evaluating its rule for every mode, on a
    // WAN (`wan`) and an inside network (`lan`).
    const doc = {
      networks: {
        wan: { role: 'wan', ipv6: {} },
        lan: { ipv6: {} },
        sync: { role: 'sync', ipv6: {} },
      },
    };
    const where = Object.fromEntries(
      objectLayout(ipv6).elements.map((e) => {
        // A mode-bound control is wrapped in a layout that holds its rule.
        const w = e as {
          elements?: { scope: string }[];
          scope?: string;
          rule?: { condition: ValidateFunctionCondition };
        };
        const c = { scope: w.scope ?? w.elements![0].scope, rule: w.rule };
        const cases = ['wan', 'lan', 'sync'].flatMap((net) =>
          ['dhcpv6', 'ra', 'static', 'delegated']
            .filter((mode) =>
              c.rule
                ? c.rule.condition.validate({
                    data: mode,
                    fullData: doc,
                    path: `networks.${net}.ipv6`,
                    uischemaElement: e,
                    config: {},
                  })
                : true,
            )
            .map((mode) => `${net}:${mode}`),
        );
        return [c.scope.split('/').pop(), cases.join(' ')];
      }),
    );
    // The sync network takes no IPv6 at all; that rule is the network's
    // (below), so only role-bound fields leave it out here.
    expect(where).toEqual({
      mode: 'wan:dhcpv6 wan:ra wan:static wan:delegated lan:dhcpv6 lan:ra lan:static lan:delegated sync:dhcpv6 sync:ra sync:static sync:delegated',
      prefix_length: 'wan:dhcpv6 lan:dhcpv6 sync:dhcpv6',
      subnet_id: 'wan:delegated lan:delegated sync:delegated',
      prefix: 'wan:static lan:static sync:static',
      gateway: 'wan:static',
      vip: 'wan:static',
      dns: 'lan:static lan:delegated',
      addresses: 'wan:static',
    });
  });

  it("shows only the chosen mode's fields", async () => {
    // A control, found by its label (a field's, a group's, a list's header),
    // is hidden by a `display: none` on itself or a parent, or by not
    // being drawn at all. Within the IPv6 group where there is one: a
    // network has a `gateway` of its own.
    const shown = (el: HTMLElement, label: string) => {
      const group = [...el.querySelectorAll('fieldset')].find(
        (f) => f.querySelector(':scope > legend')?.textContent?.trim() === 'IPv6',
      );
      const scope = (group as HTMLElement | undefined) ?? el;
      const f = [...scope.querySelectorAll('mat-label, legend, h3, label, th')].find(
        (l) => l.textContent?.trim().replace(/\*$/, '') === label,
      );
      for (let n = f as HTMLElement | null; n && n !== el; n = n.parentElement) {
        if (n.style?.display === 'none') return false;
      }
      return !!f;
    };
    const delegated = await render(ipv6, { mode: 'delegated', subnet_id: 1 });
    expect(shown(delegated.el, 'Subnet ID')).toBe(true);
    expect(shown(delegated.el, 'Prefix length')).toBe(false);
    expect(shown(delegated.el, 'Gateway')).toBe(false);
    TestBed.resetTestingModule();
    const dhcpv6 = await render(ipv6, { mode: 'dhcpv6' });
    expect(shown(dhcpv6.el, 'Prefix length')).toBe(true);
    expect(shown(dhcpv6.el, 'Subnet ID')).toBe(false);
    // Nested in a network, as the editor draws it.
    TestBed.resetTestingModule();
    const network = await render(entry('networks'), {
      port: 'eth1',
      role: 'wan',
      ipv6: { mode: 'dhcpv6' },
    });
    expect(shown(network.el, 'Prefix length')).toBe(true);
    expect(shown(network.el, 'Subnet ID')).toBe(false);
    // A static WAN takes a gateway, not resolvers; a static inside
    // network the opposite.
    TestBed.resetTestingModule();
    const staticWan = await render(entry('networks'), {
      port: 'eth1',
      role: 'wan',
      ipv6: { mode: 'static', prefix: '2001:db8:ffff::/64' },
    });
    expect(shown(staticWan.el, 'Gateway')).toBe(true);
    expect(shown(staticWan.el, 'DNS')).toBe(false);
    TestBed.resetTestingModule();
    const staticLan = await render(entry('networks'), {
      port: 'eth2',
      ipv6: { mode: 'static', prefix: '2001:db8:0:1::/64' },
    });
    expect(shown(staticLan.el, 'Gateway')).toBe(false);
    expect(shown(staticLan.el, 'DNS')).toBe(true);
    expect(shown(staticLan.el, 'Prefix')).toBe(true);
    // The sync network: no IPv6 group at all.
    TestBed.resetTestingModule();
    const sync = await render(entry('networks'), { port: 'eth3', role: 'sync' });
    expect(shown(sync.el, 'IPv6')).toBe(false);
    TestBed.resetTestingModule();
    const service = await render(entry('networks'), { port: 'eth3' });
    expect(shown(service.el, 'IPv6')).toBe(true);
  });
});
