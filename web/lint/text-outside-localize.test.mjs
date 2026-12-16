import { describe, it } from 'node:test';
import { RuleTester } from 'eslint';
import tsParser from '@typescript-eslint/parser';
import textOutsideLocalize from './text-outside-localize.mjs';

RuleTester.describe = describe;
RuleTester.it = it;
RuleTester.itOnly = it.only;

const tester = new RuleTester({ languageOptions: { parser: tsParser } });
const reported = [{ messageId: 'textOutsideLocalize' }];

tester.run('text-outside-localize', textOutsideLocalize, {
  valid: [
    { name: 'a sentence inside $localize', code: 'const s = $localize`No artefacts yet.`;' },
    {
      name: 'a sentence with a placeholder inside $localize',
      code: 'const s = $localize`Refused ${count}:count: pulls since yesterday.`;',
    },
    { name: 'a single word', code: "const s = 'operator';" },
    { name: 'a route', code: "const s = '/supply/artefacts';" },
    { name: 'utility classes', code: "const s = 'flex items-center gap-2 text-sm';" },
    { name: 'lowercase words', code: "const s = 'relative flex';" },
    { name: 'an import source', code: "import { x } from '@angular/core';" },
    { name: 'an interpolated path', code: 'const s = `/api/advisories/${id}/affected`;' },
    {
      name: 'a one-word label inside $localize',
      code: 'const r = { label: $localize`Artefacts` };',
    },
    {
      name: 'a single word on a property that is not shown',
      code: "const r = { path: 'artefacts' };",
    },
    { name: 'an empty label', code: "const r = { label: '' };" },
    { name: 'a label made only of a value', code: 'const r = { label: `${name}` };' },
    { name: 'a path joined to a value', code: "const s = '/api/advisories/' + id;" },
    { name: 'classes joined to a value', code: "const s = 'text-' + tone;" },
    { name: 'a sum', code: "const n = 'sha256:'.length + 12;" },
    { name: 'values joined without text', code: 'const s = first.toUpperCase() + rest;' },
  ],
  invalid: [
    {
      name: 'a sentence joined to a value',
      code: "const s = 'Refused ' + count + ' pulls since yesterday.';",
      errors: reported,
    },
    {
      name: 'a label joined to a value',
      code: "const r = { label: 'Copy ' + name };",
      errors: reported,
    },
    { name: 'a sentence in quotes', code: "const s = 'No artefacts yet.';", errors: reported },
    { name: 'a capitalised label', code: "const s = 'Find affected';", errors: reported },
    {
      name: 'a sentence in an untagged template',
      code: 'const s = `Refused ${count} pulls since yesterday.`;',
      errors: reported,
    },
    {
      name: 'a sentence in a template tagged by something else',
      code: 'const s = html`Refused ${count} pulls.`;',
      errors: reported,
    },
    { name: 'a one-word label', code: "const r = { label: 'Artefacts' };", errors: reported },
    { name: 'a one-word route title', code: "const r = { title: 'Audit' };", errors: reported },
    { name: 'a one-word heading', code: "const r = { heading: 'Feeds' };", errors: reported },
    {
      name: 'a one-word accessible name',
      code: "const r = { ariaLabel: 'Close' };",
      errors: reported,
    },
    {
      name: 'a one-word placeholder',
      code: "const r = { placeholder: 'Search' };",
      errors: reported,
    },
    { name: 'a one-word meaning', code: "const r = { meaning: 'Severity' };", errors: reported },
    { name: 'a one-word trail', code: "const r = { trail: 'Settings' };", errors: reported },
    {
      name: 'a one-word label in an untagged template',
      code: 'const r = { label: `Artefacts` };',
      errors: reported,
    },
    {
      name: 'a one-word label chosen by a condition',
      code: "const r = { label: isOpen ? 'Open' : $localize`Closed` };",
      errors: reported,
    },
  ],
});
