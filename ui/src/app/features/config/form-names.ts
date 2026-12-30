// JSON Forms finds a value by its names joined with dots, and splits that
// path at every dot, so it can't find an entry whose own name has one (a
// DNS record `git.example.org`, a rule `web.tls`). The forms are given such
// names with a stand-in for each dot, and what they give back is put right.

/** Stands for a dot in a name: a private-use character, in no real name. */
const STAND_IN = '\uE000';

/** A name as the forms have it. */
export const formName = (name: string): string => name.replaceAll('.', STAND_IN);
/** A form's name as the document has it. */
export const realName = (name: string): string => name.replaceAll(STAND_IN, '.');

/** `v` with every name in it changed by `f`: `v` itself if none changes. */
function renamed(v: unknown, f: (name: string) => string): unknown {
  if (typeof v !== 'object' || v === null) return v;
  if (Array.isArray(v)) {
    const items = v.map((x) => renamed(x, f));
    return items.some((x, i) => x !== v[i]) ? items : v;
  }
  let same = true;
  const entries = Object.entries(v).map(([k, x]): [string, unknown] => {
    const [name, value] = [f(k), renamed(x, f)];
    same &&= name === k && value === x;
    return [name, value];
  });
  return same ? v : Object.fromEntries(entries);
}

/**
 * The form's data for each document or part of one, both ways. A form
 * given back what it just gave must get the same object: it takes another
 * one as new data, and would report a change without end.
 */
const forms = new WeakMap<object, unknown>();

/** Data for a form, from a document or a part of one. */
export function toForm<T>(data: T): T {
  if (typeof data !== 'object' || data === null) return data;
  if (!forms.has(data)) forms.set(data, renamed(data, formName));
  return forms.get(data) as T;
}

/** What a form gave back, as the document has it. */
export function fromForm<T>(data: T): T {
  const real = renamed(data, realName) as T;
  if (typeof real === 'object' && real !== null && real !== data) forms.set(real, data);
  return real;
}
