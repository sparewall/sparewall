import { formName, fromForm, realName, toForm } from './form-names';

describe('names with dots in a form', () => {
  const doc = {
    records: { nas: '192.0.2.20', 'git.example.org': '192.0.2.22' },
    list: [{ 'a.b': 1 }, 'x.y'],
  };

  it('gives the form no name with a dot, and changes no value', () => {
    const form = toForm(doc);
    expect(Object.keys(form.records)).toEqual(['nas', formName('git.example.org')]);
    expect(formName('git.example.org')).not.toContain('.');
    expect(realName(formName('git.example.org'))).toBe('git.example.org');
    expect(form.list[1]).toBe('x.y');
    expect(fromForm(form)).toEqual(doc);
  });

  it('gives a form back the object it gave, so that it sees no change', () => {
    const given = { [formName('a.b')]: { c: 1 } };
    const real = fromForm(given);
    expect(real).toEqual({ 'a.b': { c: 1 } });
    expect(toForm(real)).toBe(given);
    expect(toForm(doc)).toBe(toForm(doc));
  });

  it('leaves data without such names as it is', () => {
    const plain = { a: { b: ['c.d'] } };
    expect(toForm(plain)).toBe(plain);
    expect(fromForm(plain)).toBe(plain);
    expect(toForm(undefined)).toBeUndefined();
  });
});
