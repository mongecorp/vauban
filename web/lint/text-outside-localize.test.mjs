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
  ],
  invalid: [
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
  ],
});
