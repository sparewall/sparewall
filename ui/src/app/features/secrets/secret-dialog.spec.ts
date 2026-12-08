import { ApplicationRef } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { MAT_DIALOG_DATA, MatDialogRef } from '@angular/material/dialog';

import { SecretData, SecretDialog, expectedFormat } from './secret-dialog';

describe('SecretDialog', () => {
  const close = vi.fn();

  async function open(data: SecretData) {
    close.mockReset();
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      imports: [SecretDialog],
      providers: [
        { provide: MAT_DIALOG_DATA, useValue: data },
        { provide: MatDialogRef, useValue: { close } },
      ],
    });
    const fixture = TestBed.createComponent(SecretDialog);
    await fixture.whenStable();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  }

  async function fill(data: SecretData, values: string[]) {
    close.mockReset();
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      imports: [SecretDialog],
      providers: [
        { provide: MAT_DIALOG_DATA, useValue: data },
        { provide: MatDialogRef, useValue: { close } },
      ],
    });
    const fixture = TestBed.createComponent(SecretDialog);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const inputs = [...el.querySelectorAll('input:not([type=checkbox])')] as HTMLInputElement[];
    values.forEach((v, i) => {
      inputs[i].value = v;
      inputs[i].dispatchEvent(new Event('input'));
    });
    await fixture.whenStable();
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    return el;
  }

  it('adds a secret, the pair’s by default', async () => {
    await fill({ pair: true }, [' cf-token ', 'v@lue', 'v@lue']);
    expect(close).toHaveBeenCalledWith({ name: 'cf-token', value: 'v@lue', cluster: true });
  });

  it('wants the value twice the same, and a name the node takes', async () => {
    let el = await fill({ pair: false }, ['cf', 'one', 'two']);
    expect(close).not.toHaveBeenCalled();
    expect(el.textContent).toContain('The values differ.');
    el = await fill({ pair: false }, ['-bad', 'one', 'one']);
    expect(close).not.toHaveBeenCalled();
    expect(el.textContent).toContain('starting with a letter or digit');
  });

  it('replaces a named secret without asking its name, and says the version goes up', async () => {
    const el = await fill({ name: 'backup-password', pair: false }, ['new', 'new']);
    expect(el.textContent).toContain('Replace backup-password');
    expect(close).toHaveBeenCalledWith({ name: 'backup-password', value: 'new', cluster: true });
  });

  it('never puts a value in the page', async () => {
    const el = await fill({ pair: false }, ['cf', 'hunter2', 'hunter2']);
    expect(el.textContent).not.toContain('hunter2');
    for (const i of el.querySelectorAll('input:not([type=checkbox])')) {
      if ((i as HTMLInputElement).value === 'hunter2')
        expect((i as HTMLInputElement).type).toBe('password');
    }
  });

  // #391: credentials are KEY=value lines.
  it('takes a value of several lines, typed once and sent as typed', async () => {
    const { fixture, el } = await open({ pair: false });
    const name = el.querySelector('input') as HTMLInputElement;
    name.value = 'crowdsec-blocklist';
    name.dispatchEvent(new Event('input'));
    (el.querySelector('mat-checkbox input') as HTMLInputElement).click();
    await fixture.whenStable();
    expect(el.textContent).toContain('shown as you type');
    expect(el.textContent).not.toContain('Value again');
    const area = el.querySelector('textarea') as HTMLTextAreaElement;
    area.value = 'USERNAME=u\nPASSWORD=p\n';
    area.dispatchEvent(new Event('input'));
    await fixture.whenStable();
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    expect(close).toHaveBeenCalledWith({
      name: 'crowdsec-blocklist',
      value: 'USERNAME=u\nPASSWORD=p\n',
      cluster: true,
    });
  });

  it('says what a setting expects, and starts with several lines for it', async () => {
    const usedBy = (n: string) => (n === 'cs' ? ['blocklists.crowdsec.credentials'] : []);
    const { el } = await open({ name: 'cs', pair: false, usedBy });
    expect(el.querySelector('[data-testid=format]')?.textContent).toContain('USERNAME=');
    expect(el.querySelector('textarea')).not.toBeNull();
    // Unchecked, it stays unchecked.
    (el.querySelector('mat-checkbox input') as HTMLInputElement).click();
    await TestBed.inject(ApplicationRef).whenStable();
    expect(el.querySelector('textarea')).toBeNull();
    expect(el.textContent).toContain('Value again');
    const plain = await open({ name: 'other', pair: false, usedBy });
    expect(plain.el.querySelector('[data-testid=format]')).toBeNull();
    expect(plain.el.querySelector('textarea')).toBeNull();
  });

  it('reads a value from a file, never showing it', async () => {
    const { fixture, el } = await open({ name: 'backup-creds', pair: false });
    const picker = el.querySelector('[data-testid=picker]') as HTMLInputElement;
    const file = new File(['AWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s3cret\n'], 'creds.env');
    Object.defineProperty(picker, 'files', { value: [file] });
    picker.dispatchEvent(new Event('change'));
    await new Promise((r) => setTimeout(r, 0));
    await fixture.whenStable();
    expect(el.querySelector('[data-testid=file]')?.textContent).toContain('creds.env');
    expect(el.textContent).not.toContain('s3cret');
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    expect(close).toHaveBeenCalledWith({
      name: 'backup-creds',
      value: 'AWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s3cret\n',
      cluster: true,
    });
  });

  it('generates a WireGuard key, never showing it (#498)', async () => {
    const { fixture, el } = await open({ name: 'psk-ra-alice', pair: false });
    (el.querySelector('[data-testid=generate]') as HTMLButtonElement).click();
    await fixture.whenStable();
    expect(el.querySelector('[data-testid=generated]')).not.toBeNull();
    expect(el.querySelector('input[type=password]')).toBeNull();
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    const r = close.mock.calls.at(-1)![0] as { name: string; value: string; cluster: boolean };
    expect(r.name).toBe('psk-ra-alice');
    expect(r.value).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(atob(r.value).length).toBe(32);
    expect(el.textContent).not.toContain(r.value);
  });

  it('starts the next line on Shift+Enter in the hidden value', async () => {
    const { fixture, el } = await open({ name: 'creds', pair: false });
    const value = el.querySelectorAll('input[type=password]')[0] as HTMLInputElement;
    value.value = 'USERNAME=u';
    value.dispatchEvent(new Event('input'));
    const key = new KeyboardEvent('keydown', { key: 'Enter', shiftKey: true, cancelable: true });
    value.dispatchEvent(key);
    await fixture.whenStable();
    expect(key.defaultPrevented).toBe(true);
    const area = el.querySelector('textarea') as HTMLTextAreaElement;
    expect(area.value).toBe('USERNAME=u\n');
    expect(document.activeElement).toBe(area);
    expect(area.selectionStart).toBe(area.value.length);
    area.value = 'USERNAME=u\nPASSWORD=p';
    area.dispatchEvent(new Event('input'));
    await fixture.whenStable();
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    expect(close).toHaveBeenCalledWith({
      name: 'creds',
      value: 'USERNAME=u\nPASSWORD=p',
      cluster: true,
    });
  });

  it('leaves Shift+Enter to an input method while it composes', async () => {
    const { fixture, el } = await open({ name: 'creds', pair: false });
    const value = el.querySelectorAll('input[type=password]')[0] as HTMLInputElement;
    const key = new KeyboardEvent('keydown', {
      key: 'Enter',
      shiftKey: true,
      isComposing: true,
      cancelable: true,
    });
    value.dispatchEvent(key);
    await fixture.whenStable();
    expect(key.defaultPrevented).toBe(false);
    expect(el.querySelector('textarea')).toBeNull();
  });

  it('knows which settings take credentials', () => {
    expect(expectedFormat(['blocklists.crowdsec.credentials'])).toContain('USERNAME=');
    expect(expectedFormat(['backup.credentials'])).toContain('KEY=value');
    expect(expectedFormat(['vpn.roadwarrior.private_key'])).toBeUndefined();
    expect(expectedFormat([])).toBeUndefined();
  });
});
