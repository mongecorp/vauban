import { describe, it } from 'node:test';
import { RuleTester } from 'eslint';
import templateParser from '@angular-eslint/template-parser';
import textInTemplateExpressions from './text-in-template-expressions.mjs';

RuleTester.describe = describe;
RuleTester.it = it;
RuleTester.itOnly = it.only;

const tester = new RuleTester({ languageOptions: { parser: templateParser } });
const reported = [{ messageId: 'textInTemplateExpression' }];
const twice = [...reported, ...reported];

tester.run('text-in-template-expressions', textInTemplateExpressions, {
  valid: [
    { name: 'a value shown as it is', code: '<p>{{ artefact.digest }}</p>' },
    { name: 'a comparison in a condition', code: "<p>{{ state === 'released' ? count : 0 }}</p>" },
    { name: 'a pipe argument', code: "<p>{{ pushedAt | date: 'short' }}</p>" },
    { name: 'numbers chosen by a condition', code: '<p>{{ isOpen ? 1 : 2 }}</p>' },
    { name: 'a class prefix in a binding', code: `<p [class]="'text-' + tone"></p>` },
    { name: 'a route in a binding', code: `<a [routerLink]="'/supply/' + path"></a>` },
    {
      name: 'classes chosen in a binding',
      code: `<p [class]="isSignedIn ? 'max-w-xl p-6' : 'items-center text-center'"></p>`,
    },
    {
      name: 'ids chosen in a binding',
      code: `<input [aria-describedby]="isRefused ? 'name-rule name-refusal' : 'name-rule'" />`,
    },
    {
      name: 'a word chosen in a binding',
      code: `<p [attr.data-state]="isOpen ? 'open' : 'closed'"></p>`,
    },
  ],
  invalid: [
    {
      name: 'labels chosen by a condition',
      code: "<button>{{ busy ? 'Verifying…' : 'Verify' }}</button>",
      errors: twice,
    },
    { name: 'a word shown on its own', code: "<p>{{ 'Done' }}</p>", errors: reported },
    {
      name: 'text joined to a value in an interpolation',
      code: "<p>{{ 'Signed in as ' + name }}</p>",
      errors: reported,
    },
    {
      name: 'a phrase joined to a value in a binding',
      code: `<vb-snippet [names]="'the token ' + name" />`,
      errors: reported,
    },
  ],
});
