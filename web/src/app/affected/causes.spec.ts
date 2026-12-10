import { clearTranslations, loadTranslations } from '@angular/localize';
import { causeSaid } from './affected-answer';

describe('the undetermined causes', () => {
  beforeAll(() => loadTranslations({ 'cause.not-analysed': 'Pas encore analysé' }));
  afterAll(() => clearTranslations());

  it('says a cause in the translation keyed on its stable id', () => {
    expect(causeSaid('not-analysed')).toBe('Pas encore analysé');
  });

  it('says an untranslated cause in English, the source language', () => {
    expect(causeSaid('limit-crossed')).toBe('Extraction limit crossed');
  });
});
