import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideNoopAnimations } from '@angular/platform-browser/animations';
import { provideRouter } from '@angular/router';

import openapi from '../../../../../docs/api/openapi.json';
import { CallFailed, callUrl } from '../../api/api-client';
import { NodeEvents } from '../../core/node-events';
import { Session } from '../../core/session';
import { Router } from '@angular/router';
import { Config, sectionOf } from './config';
import { ConfigChanges, Outcome, issues, warningPlaces } from './config-changes';
import { markWarnings } from './warning-fields';
import { entryOf, segments } from './map-control';

const doc = {
  networks: {
    users: { port: 'uplink', role: 'inside', vlan: 20, mtu: 1500 },
    guests: { port: 'uplink', role: 'inside', vlan: 30 },
  },
};

async function render(outcome: Outcome, config: typeof doc = doc) {
  const review = vi.fn().mockResolvedValue(outcome);
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideNoopAnimations(),
      provideRouter([]),
      { provide: ConfigChanges, useValue: { review } },
      { provide: NodeEvents, useValue: { count: signal(0) } },
      { provide: Session, useValue: { can: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(Config);
  fixture.componentRef.setInput('section', 'networks');
  TestBed.tick();
  const http = TestBed.inject(HttpTestingController);
  http.expectOne('/openapi.json').flush(openapi);
  http
    .expectOne(callUrl('org.sparewall.Firewall.GetConfig'))
    .flush({ generation: { id: 1 }, config: structuredClone(config) });
  await fixture.whenStable();
  fixture.detectChanges();
  const page = fixture.componentInstance as unknown as {
    edited(d: unknown): void;
    review(): Promise<void>;
  };
  // An edit the node will refuse, then its review.
  const edited = structuredClone(config);
  edited.networks.users.mtu = 100;
  page.edited(edited);
  const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
  await page.review();
  await fixture.whenStable();
  fixture.detectChanges();
  return { el: fixture.nativeElement as HTMLElement, review, navigate, page };
}

describe('Config', () => {
  it('marks a refused field, its entry and its section, and lists every reason (#305)', async () => {
    const { el, review } = await render({
      applied: false,
      problems: ['networks.users.mtu: must be 576-9216', 'dry run: nft says no'],
      issues: [{ pointer: '/networks/users/mtu', message: 'must be 576-9216' }],
    });
    expect(review).toHaveBeenCalledOnce();
    // Every reason in the list above the form, with or without a field.
    expect([...el.querySelectorAll('ul.problems li')].map((l) => l.textContent?.trim())).toEqual([
      'networks.users.mtu: must be 576-9216',
      'dry run: nft says no',
    ]);
    // The section in the list.
    expect(el.querySelector('nav [data-section=networks] .flagged')).not.toBeNull();
    expect(el.querySelector('nav [data-section=zones] .flagged')).toBeNull();
    // The entry, marked and opened; the other one neither.
    const users = el.querySelector('[data-entry=users]')!;
    expect(users.querySelector('.faulty')).not.toBeNull();
    expect(users.classList).toContain('mat-expanded');
    const guests = el.querySelector('[data-entry=guests]')!;
    expect(guests.querySelector('.faulty')).toBeNull();
    expect(guests.classList).not.toContain('mat-expanded');
    // The field itself.
    expect(users.textContent).toContain('must be 576-9216');
  });

  it('keeps names that extend one another apart (#337 review)', async () => {
    const withDots = {
      networks: {
        ...structuredClone(doc.networks),
        'users.lab': { port: 'uplink', role: 'inside' },
      },
    } as typeof doc;
    const { el } = await render(
      {
        applied: false,
        problems: ["networks.'users.lab'.vlan: required"],
        issues: [{ pointer: '/networks/users.lab/vlan', message: 'required' }],
      },
      withDots,
    );
    expect(el.querySelector('[data-entry="users.lab"] .faulty')).not.toBeNull();
    expect(el.querySelector('[data-entry=users] .faulty')).toBeNull();
  });

  it('shows and changes an entry with dots in its name (#641)', async () => {
    const withDots = {
      networks: {
        ...structuredClone(doc.networks),
        'lab.example.org': { port: 'uplink', role: 'inside', mtu: 1400 },
      },
    } as typeof doc;
    const { el, review, page } = await render(
      {
        applied: false,
        problems: ['refused'],
        issues: [{ pointer: '/networks/lab.example.org/mtu', message: 'must be 576-9216' }],
      },
      withDots,
    );
    const lab = el.querySelector('[data-entry="lab.example.org"]')!;
    expect(lab.querySelector('mat-panel-title')!.textContent).toContain('lab.example.org');
    expect(lab.textContent).toContain('must be 576-9216');
    const mtu = [...lab.querySelectorAll('mat-form-field')]
      .find((f) => f.querySelector('mat-label')?.textContent?.trim() === 'MTU')!
      .querySelector('input')!;
    expect(mtu.value).toBe('1,400');
    mtu.value = '1300';
    mtu.dispatchEvent(new Event('input'));
    // JSON Forms gathers keystrokes for a moment.
    await new Promise((r) => setTimeout(r, 400));
    await page.review();
    const sent = structuredClone(withDots) as { networks: Record<string, { mtu?: number }> };
    sent.networks['users'].mtu = 100;
    sent.networks['lab.example.org'].mtu = 1300;
    expect(review.mock.lastCall![0]).toEqual(sent);
  });

  it('marks nothing for reasons with no place in the document', async () => {
    const { el } = await render({ applied: false, problems: ['dry run: nft says no'], issues: [] });
    expect(el.querySelectorAll('ul.problems li').length).toBe(1);
    expect(el.querySelector('nav .flagged')).toBeNull();
    expect(el.querySelector('.faulty')).toBeNull();
  });
});

describe('warnings (#375)', () => {
  const mtu = { pointer: '/networks/users/mtu', message: 'a small MTU fragments' };

  it('mark their field, entry and section in the warning style, not as errors', async () => {
    const { el, review } = await render({
      applied: false,
      problems: [],
      issues: [],
      warnings: [mtu],
    });
    expect(review.mock.calls[0][3]).toBe(true); // the editor links warnings to their place
    expect(el.querySelector('nav [data-section=networks] .warned')).not.toBeNull();
    expect(el.querySelector('nav .flagged')).toBeNull();
    const users = el.querySelector('[data-entry=users]')!;
    expect(users.querySelector('.warned')).not.toBeNull();
    expect(users.querySelector('.faulty')).toBeNull();
    expect(users.classList).toContain('mat-expanded');
    expect(users.textContent).toContain('Warning: a small MTU fragments');
    markWarnings(el);
    const field = [...users.querySelectorAll('mat-form-field')].find((f) =>
      f.textContent?.includes('Warning:'),
    );
    expect(field?.classList).toContain('sw-warning');
    expect(el.querySelector('[data-entry=guests] .warned')).toBeNull();
  });

  it('give way to a refusal on the same section and entry', async () => {
    const { el } = await render({
      applied: false,
      problems: ['networks.users.mtu: must be 576-9216'],
      issues: [{ pointer: '/networks/users/mtu', message: 'must be 576-9216' }],
      warnings: [mtu],
    });
    expect(el.querySelector('nav [data-section=networks] .flagged')).not.toBeNull();
    expect(el.querySelector('nav [data-section=networks] .warned')).toBeNull();
    const users = el.querySelector('[data-entry=users]')!;
    expect(users.querySelector('.faulty')).not.toBeNull();
    expect(users.querySelector('.warned')).toBeNull();
    markWarnings(el);
    // A field with an error as well stays an error.
    expect(el.querySelector('.sw-warning')).toBeNull();
  });

  it('show their place when the review is left to see one', async () => {
    const { navigate } = await render({
      applied: false,
      problems: [],
      issues: [],
      warnings: [mtu],
      show: '/networks/users/mtu',
    });
    expect(navigate).toHaveBeenCalledWith(['/config', 'networks'], {
      queryParams: { find: 'users.mtu' },
    });
  });

  it('pair each line with its place; none from a node before 0.8.0', () => {
    const reply = {
      warnings: ['networks.users.mtu: a small MTU fragments', 'no WAN yet'],
      issues: [
        {
          path: 'networks.users.mtu',
          pointer: '/networks/users/mtu',
          message: 'a small MTU fragments',
        },
        { path: null, pointer: null, message: 'no WAN yet' },
      ],
    };
    expect(warningPlaces(reply)).toEqual([
      { text: 'networks.users.mtu: a small MTU fragments', ...mtu },
    ]);
    expect(warningPlaces({ warnings: ['networks.users.mtu: a small MTU fragments'] })).toEqual([]);
  });
});

describe('refusals', () => {
  const refused = (parameters: Record<string, unknown>) =>
    new CallFailed(422, {
      error: 'org.sparewall.Firewall.ValidationFailed',
      parameters,
    } as never);

  it('keep the reasons that have a place in the document', () => {
    expect(
      issues(
        refused({
          errors: ['networks.users.mtu: must be 576-9216', 'dry run: no'],
          issues: [
            {
              path: 'networks.users.mtu',
              pointer: '/networks/users/mtu',
              message: 'must be 576-9216',
            },
            { path: null, pointer: null, message: 'dry run: no' },
          ],
        }),
      ),
    ).toEqual([{ pointer: '/networks/users/mtu', message: 'must be 576-9216' }]);
  });

  it('have none from a node before 0.8.0', () => {
    expect(issues(refused({ errors: ['networks.users.mtu: must be 576-9216'] }))).toEqual([]);
    expect(issues(new Error('offline'))).toEqual([]);
  });

  it('find their map entry by whole names', () => {
    expect(entryOf(segments('/networks/users.lab/vlan'), 'networks')).toBe('users.lab');
    expect(entryOf(segments('/networks/users/vlan'), 'networks')).toBe('users');
    expect(entryOf(segments('/policy/a->b/rules/web.tls/dport'), 'policy.a->b.rules')).toBe(
      'web.tls',
    );
    expect(entryOf(segments('/networks'), 'networks')).toBeUndefined();
    expect(entryOf(segments('/zones/x'), 'networks')).toBeUndefined();
    expect(segments('/policy/a~1b~0c')).toEqual(['policy', 'a/b~c']);
  });

  it('name their section', () => {
    expect(sectionOf('/networks/users/mtu')).toBe('networks');
    expect(sectionOf('/policy/users->wan/rules/web')).toBe('policy');
  });
});
