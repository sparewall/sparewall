import { TestBed } from '@angular/core/testing';
import { MAT_DIALOG_DATA, MatDialogRef } from '@angular/material/dialog';
import { provideRouter } from '@angular/router';
import { JsonSchema7 } from '@jsonforms/core';

import openapi from '../../../../../docs/api/openapi.json';
import { documentSchema } from '../config/form-schema';
import {
  PolicyData,
  PolicyDialog,
  withScheduleChoices,
  withoutEmptySchedules,
} from './policy-dialog';

const policySchema = () =>
  documentSchema(openapi as never).properties!['policy'].additionalProperties as JsonSchema7;

describe('a rule schedule picker (#331)', () => {
  it("offers the document's schedules for a rule's schedule", () => {
    const s = withScheduleChoices(policySchema(), ['homework', 'bedtime']);
    const rule = s.properties!['rules'].additionalProperties as JsonSchema7;
    expect(rule.properties!['schedule'].enum).toEqual(['bedtime', 'homework']);
    // The schema it was given is left alone.
    const was = policySchema().properties!['rules'].additionalProperties as JsonSchema7;
    expect(was.properties!['schedule'].enum).toBeUndefined();
  });

  it('leaves a free field without schedules', () => {
    const s = policySchema();
    expect(withScheduleChoices(s, [])).toBe(s);
  });

  it('takes a cleared picker as no schedule', () => {
    const p = {
      action: 'accept' as const,
      rules: {
        a: { order: 1, action: 'drop' as const, schedule: '' },
        b: { order: 2, action: 'drop' as const, schedule: 'bedtime' },
      },
    };
    const out = withoutEmptySchedules(p) as typeof p;
    expect('schedule' in out.rules.a).toBe(false);
    expect(out.rules.b.schedule).toBe('bedtime');
    expect(p.rules.a.schedule).toBe('');
    const plain = { action: 'accept' as const };
    expect(withoutEmptySchedules(plain)).toBe(plain);
  });

  it('draws the picker in the dialog', async () => {
    const data: PolicyData = {
      key: 'kids->wan',
      policy: {
        action: 'accept',
        rules: { bedtime: { order: 100, action: 'reject', schedule: 'bedtime' } },
      },
      fallback: 'accept',
      schema: withScheduleChoices(policySchema(), ['bedtime', 'homework']),
      readonly: false,
    };
    TestBed.configureTestingModule({
      imports: [PolicyDialog],
      providers: [
        provideRouter([]),
        { provide: MAT_DIALOG_DATA, useValue: data },
        { provide: MatDialogRef, useValue: { close: vi.fn() } },
      ],
    });
    const f = TestBed.createComponent(PolicyDialog);
    f.detectChanges();
    await f.whenStable();
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    el.querySelector<HTMLElement>('[data-entry="bedtime"] mat-expansion-panel-header')!.click();
    f.detectChanges();
    await f.whenStable();
    f.detectChanges();
    const inputs = [...el.querySelectorAll<HTMLInputElement>('input[aria-autocomplete]')];
    expect(inputs.map((i) => i.value)).toContain('bedtime');
  });
});
