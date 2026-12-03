import { TestBed } from '@angular/core/testing';
import { MAT_DIALOG_DATA, MatDialogRef } from '@angular/material/dialog';
import { provideNoopAnimations } from '@angular/platform-browser/animations';

import { ReviewChange, ReviewData } from './review-change';

function open(data: ReviewData) {
  const close = vi.fn();
  TestBed.configureTestingModule({
    providers: [
      provideNoopAnimations(),
      { provide: MAT_DIALOG_DATA, useValue: data },
      { provide: MatDialogRef, useValue: { close } },
    ],
  });
  const fixture = TestBed.createComponent(ReviewChange);
  fixture.detectChanges();
  return { el: fixture.nativeElement as HTMLElement, close };
}

const preview = {
  generation: { id: 2 },
  changed: ['nftables'],
  diff: ['~ networks.users.mtu = 1400'],
  warnings: ['networks.users.mtu: a small MTU fragments', 'no WAN yet'],
  unchanged: false,
  confirm_seconds: 0,
} as unknown as ReviewData['preview'];

describe('ReviewChange (#375)', () => {
  it('links a warning with a place to it, and lists one without as text', () => {
    const { el, close } = open({
      preview,
      base: 1,
      places: [
        {
          text: 'networks.users.mtu: a small MTU fragments',
          pointer: '/networks/users/mtu',
          message: 'a small MTU fragments',
        },
      ],
    });
    const items = [...el.querySelectorAll('ul.warnings li')];
    expect(items.length).toBe(2);
    expect(items[0].querySelector('button.show')).not.toBeNull();
    expect(items[1].querySelector('button.show')).toBeNull();
    (items[0].querySelector('button.show') as HTMLButtonElement).click();
    expect(close).toHaveBeenCalledWith({ show: '/networks/users/mtu' });
  });

  it('lists warnings as text without places (an older node, or a page with no editor)', () => {
    const { el } = open({ preview, base: 1 });
    expect(el.querySelectorAll('ul.warnings li').length).toBe(2);
    expect(el.querySelector('button.show')).toBeNull();
  });
});
