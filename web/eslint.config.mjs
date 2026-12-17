import angularTemplate from '@angular-eslint/eslint-plugin-template';
import templateParser from '@angular-eslint/template-parser';
import tsParser from '@typescript-eslint/parser';
import colourOutsideTokens from './lint/colour-outside-tokens.mjs';
import textInTemplateExpressions from './lint/text-in-template-expressions.mjs';
import textOutsideLocalize from './lint/text-outside-localize.mjs';

export default [
  {
    files: ['src/app/**/*.ts'],
    ignores: ['src/app/**/*.spec.ts'],
    languageOptions: { parser: tsParser },
    plugins: {
      '@angular-eslint/template': angularTemplate,
      vauban: {
        rules: {
          'colour-outside-tokens': colourOutsideTokens,
          'text-outside-localize': textOutsideLocalize,
        },
      },
    },
    processor: '@angular-eslint/template/extract-inline-html',
    rules: {
      'vauban/colour-outside-tokens': 'error',
      'vauban/text-outside-localize': 'error',
    },
  },
  {
    files: ['src/app/**/*.html'],
    languageOptions: { parser: templateParser },
    plugins: {
      '@angular-eslint/template': angularTemplate,
      vauban: {
        rules: {
          'colour-outside-tokens': colourOutsideTokens,
          'text-in-template-expressions': textInTemplateExpressions,
        },
      },
    },
    rules: {
      'vauban/colour-outside-tokens': 'error',
      'vauban/text-in-template-expressions': 'error',
      '@angular-eslint/template/i18n': [
        'error',
        {
          checkId: false,
          checkText: true,
          checkAttributes: true,
          ignoreAttributes: [
            'aria-current',
            'aria-labelledby',
            'aria-live',
            'ariaCurrentWhenActive',
            'collapsible',
            'inputmode',
            'scope',
            'sidebarContainerClass',
            'size',
            'variant',
          ],
        },
      ],
    },
  },
];
