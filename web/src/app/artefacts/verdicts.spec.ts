import { clearTranslations, loadTranslations } from '@angular/localize';
import { unevaluableBecause, verdictSaid } from './verdicts';

describe('the verdict vocabulary', () => {
  beforeAll(() =>
    loadTranslations({
      'verdict.non-compliant': 'Non conforme',
      'unevaluable.composition-unknown': 'sa composition est inconnue',
    }),
  );
  afterAll(() => clearTranslations());

  it('says a verdict in the translation keyed on its stable id', () => {
    expect(verdictSaid('non-compliant').said).toBe('Non conforme');
  });

  it('says why an artefact could not be judged in the translation keyed on its stable id', () => {
    expect(unevaluableBecause('composition-unknown')).toBe('sa composition est inconnue');
  });

  it('says an untranslated verdict in English, the source language', () => {
    expect(verdictSaid('compliant').said).toBe('Compliant');
  });
});
