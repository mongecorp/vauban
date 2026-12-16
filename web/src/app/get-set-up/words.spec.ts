import { clearTranslations, loadTranslations } from '@angular/localize';
import { tokenLeavingQuestion } from './words';

describe('the get set up vocabulary', () => {
  afterEach(() => clearTranslations());

  it('asks before leaving a token shown once, in English, the source language', () => {
    expect(tokenLeavingQuestion('jordan-laptop')).toBe(
      'Leave? The token jordan-laptop is shown only here, and leaving loses it.',
    );
  });

  it('asks before leaving a token shown once, as one sentence translated under its stable id', () => {
    loadTranslations({
      'leave.token': 'Quitter ? Le jeton {$name} n’est montré qu’ici, et partir le perd.',
    });

    expect(tokenLeavingQuestion('jordan-laptop')).toBe(
      'Quitter ? Le jeton jordan-laptop n’est montré qu’ici, et partir le perd.',
    );
  });
});
