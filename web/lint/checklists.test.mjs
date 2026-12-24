import { existsSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

const checklists = new URL('../e2e/checklists/', import.meta.url);

/** Every route the a11y sweep covers, as `e2e/routes.ts` lists them. */
function routes() {
  const listed = readFileSync(new URL('../e2e/routes.ts', import.meta.url), 'utf8');
  return [...listed.matchAll(/^\s*([`'])(\/.*)\1,$/gm)].map(([, , route]) =>
    route.replace(/\$\{[^}]*\}/g, '…'),
  );
}

/** Each row of the checklists' table: the route it names, as a pattern, and its checklists. */
function rows() {
  const table = readFileSync(new URL('README.md', checklists), 'utf8');
  return [...table.matchAll(/^\| `(\/[^`]*)`\s*\|(.*)\|$/gm)].map(([, route, named]) => ({
    route: new RegExp(
      `^${route.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{[^}]+\}|…/g, '.+')}$`,
    ),
    files: [...named.matchAll(/`([^`]+\.md)`/g)].map(([, file]) => file),
  }));
}

describe('the manual accessibility checklists', () => {
  it('read every route `e2e/routes.ts` lists, one built from an expression too', () => {
    const listed = readFileSync(new URL('../e2e/routes.ts', import.meta.url), 'utf8');

    assert.equal(routes().length, listed.match(/^\s*[`']\//gm).length);
  });

  it('name a checklist for every route the a11y sweep covers', () => {
    const named = rows();
    const unnamed = routes().filter((route) => !named.some(({ route: row }) => row.test(route)));

    assert.deepEqual(unnamed, []);
  });

  it('name only checklists that exist', () => {
    const missing = rows()
      .flatMap(({ files }) => files)
      .filter((file) => !existsSync(new URL(file, checklists)));

    assert.deepEqual(missing, []);
  });
});
