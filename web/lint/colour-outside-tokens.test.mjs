import { describe, it } from 'node:test';
import { RuleTester } from 'eslint';
import templateParser from '@angular-eslint/template-parser';
import tsParser from '@typescript-eslint/parser';
import colourOutsideTokens from './colour-outside-tokens.mjs';

RuleTester.describe = describe;
RuleTester.it = it;
RuleTester.itOnly = it.only;

const reported = [{ messageId: 'colourOutsideTokens' }];

new RuleTester({ languageOptions: { parser: tsParser } }).run(
  'colour-outside-tokens in TypeScript',
  colourOutsideTokens,
  {
    valid: [
      { name: 'token utilities', code: "const s = 'text-refused bg-muted border-compliant';" },
      { name: 'a token with an opacity', code: "const s = 'bg-primary/80 text-foreground';" },
      {
        name: 'a variant of a token',
        code: "const s = 'hover:bg-accent dark:text-muted-foreground';",
      },
      { name: 'a size, not a colour', code: "const s = 'text-sm border-2 ring-3';" },
      {
        name: 'colours that are not from the palette',
        code: "const s = 'bg-transparent text-current';",
      },
      { name: 'a border side with a width', code: "const s = 'border-t-2 border-x';" },
      { name: 'an element id', code: "const s = document.querySelector('#waiver-justification');" },
      { name: 'a word containing a colour name', code: "const s = 'redirect to the blueprint';" },
      {
        name: 'a component template, left to the template rule',
        code: 'const c = { template: `<input #fade /><p class="text-red-500"></p>` };',
      },
    ],
    invalid: [
      { name: 'a palette text colour', code: "const s = 'flex text-red-500';", errors: reported },
      { name: 'a palette background', code: "const s = 'bg-amber-100 p-2';", errors: reported },
      {
        name: 'a palette colour behind a variant',
        code: "const s = 'hover:border-sky-600';",
        errors: reported,
      },
      { name: 'white from the palette', code: "const s = 'text-white';", errors: reported },
      { name: 'a hex colour', code: "const s = '#ff8800';", errors: reported },
      { name: 'a short hex colour', code: "const s = 'color: #fff';", errors: reported },
      { name: 'an rgb colour', code: "const s = 'rgb(255 0 0)';", errors: reported },
      { name: 'an oklch colour', code: 'const s = `oklch(0.6 0.1 40)`;', errors: reported },
      { name: 'an arbitrary hex background', code: "const s = 'bg-[#fff]';", errors: reported },
      { name: 'an arbitrary hex text colour', code: "const s = 'text-[#c00]';", errors: reported },
      {
        name: 'a palette colour on one border side',
        code: "const s = 'border-t-red-500';",
        errors: reported,
      },
      {
        name: 'a palette colour on a border axis',
        code: "const s = 'border-x-amber-200';",
        errors: reported,
      },
      {
        name: 'a palette colour on a logical border',
        code: "const s = 'border-s-sky-300';",
        errors: reported,
      },
      {
        name: 'a palette drop shadow',
        code: "const s = 'drop-shadow-rose-500';",
        errors: reported,
      },
      { name: 'a palette inset ring', code: "const s = 'inset-ring-lime-400';", errors: reported },
    ],
  },
);

new RuleTester({ languageOptions: { parser: templateParser } }).run(
  'colour-outside-tokens in templates',
  colourOutsideTokens,
  {
    valid: [
      { name: 'token classes', code: '<p class="text-refused bg-muted">x</p>' },
      { name: 'a template reference', code: '<input #fade />' },
      {
        name: 'a token chosen in a binding',
        code: `<p [class]="isOn ? 'text-compliant' : 'text-muted-foreground'"></p>`,
      },
    ],
    invalid: [
      { name: 'a palette class', code: '<p class="text-green-700">x</p>', errors: reported },
      {
        name: 'a palette class chosen in a binding',
        code: `<p [class]="isOn ? 'bg-rose-50' : ''"></p>`,
        errors: reported,
      },
      {
        name: 'a literal colour in a style',
        code: '<p style="color: #c00">x</p>',
        errors: reported,
      },
      { name: 'a named colour in a style', code: '<p style="color: red">x</p>', errors: reported },
      {
        name: 'a named background in a style',
        code: '<p style="background: white">x</p>',
        errors: reported,
      },
    ],
  },
);
