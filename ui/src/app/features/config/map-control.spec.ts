import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { MatDialog } from '@angular/material/dialog';
import { JsonFormsModule } from '@jsonforms/angular';
import { JsonSchema7, UISchemaElement } from '@jsonforms/core';
import { of } from 'rxjs';

import openapi from '../../../../../docs/api/openapi.json';
import { documentSchema } from './form-schema';
import { formName, fromForm, toForm } from './form-names';
import { noEvalAjv } from './no-eval-ajv';
import { configRenderers } from './renderers';

const doc = documentSchema(openapi as never);

@Component({
  imports: [JsonFormsModule],
  template: `
    <jsonforms
      [data]="data"
      [schema]="schema"
      [uischema]="uischema"
      [renderers]="renderers"
      [ajv]="ajv"
      validationMode="NoValidation"
      (dataChange)="changed.set($event)"
    />
  `,
})
class Host {
  readonly schema = doc;
  readonly uischema = {
    type: 'Control',
    scope: '#/properties/dhcp',
    label: false,
  } as UISchemaElement;
  data: unknown = { dhcp: { lease_time: 600, users: { pool: '192.0.2.100-192.0.2.199' } } };
  readonly renderers = configRenderers;
  readonly ajv = noEvalAjv;
  readonly changed = signal<unknown>(undefined);
}

describe('named entries beside fields (dhcp)', () => {
  const open = vi.fn((_c: unknown, _o: { data: { taken: string[] } }) => ({
    afterClosed: () => of(undefined as string | undefined),
  }));

  beforeEach(() => {
    open.mockClear();
    TestBed.configureTestingModule({ providers: [{ provide: MatDialog, useValue: { open } }] });
  });

  it('lists the networks, not the fields, and reserves every field name', async () => {
    const fixture = TestBed.createComponent(Host);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const titles = [...el.querySelectorAll('mat-panel-title')].map((t) => t.textContent?.trim());
    expect(titles).toEqual(['users']);

    const add = [...el.querySelectorAll('button')].find((b) => b.textContent?.includes('Add'));
    add!.click();
    const taken = open.mock.calls[0][1].data.taken;
    // Set or not, a field's name cannot become a network's.
    const fields = Object.keys((doc.properties!['dhcp'] as JsonSchema7).properties!);
    expect(fields).toContain('provider');
    expect(taken).toEqual(expect.arrayContaining(['users', ...fields]));
  });

  it('adds and renames to names with dots, and knows which are taken (#641)', async () => {
    const fixture = TestBed.createComponent(Host);
    const doc = { dhcp: { 'a.b': { pool: 'x' }, 'a\uE000b': { pool: 'y' } } };
    fixture.componentInstance.data = toForm(doc);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const now = () => fromForm(fixture.componentInstance.changed());
    const click = async (within: Element, text: string, answer: string) => {
      open.mockReturnValueOnce({ afterClosed: () => of(answer) });
      [...within.querySelectorAll('button')].find((b) => b.textContent?.includes(text))!.click();
      await fixture.whenStable();
      await new Promise((r) => setTimeout(r, 20));
    };
    await click(el, 'Add', 'lab.example.org');
    expect(open.mock.lastCall![1].data.taken).toEqual(expect.arrayContaining(['a.b', 'a\uE000b']));
    expect(now()).toEqual({ dhcp: { ...doc.dhcp, 'lab.example.org': {} } });
    const panel = el.querySelector('[data-entry="a.b"]')!;
    (panel.querySelector('mat-expansion-panel-header') as HTMLElement).click();
    await fixture.whenStable();
    await click(panel, 'Rename', 'c.d');
    expect(open.mock.lastCall![1].data).toMatchObject({ name: 'a.b' });
    expect(now()).toEqual({
      dhcp: { 'c.d': { pool: 'x' }, 'a\uE000b': { pool: 'y' }, 'lab.example.org': {} },
    });
    expect(formName('a.b')).not.toBe(formName('a\uE000b'));
  });
});
