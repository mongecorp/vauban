import { clearTranslations, loadTranslations } from '@angular/localize';
import { severitySaid } from './severity';

describe('a severity in words', () => {
  afterEach(() => clearTranslations());

  it('says the policy’s severity in English, the source language', () => {
    expect(severitySaid('critical')).toBe('Critical');
  });

  it('says a feed’s severity whatever its case', () => {
    expect(severitySaid('MODERATE')).toBe('Moderate');
  });

  it('says a severity in the translation keyed on its stable id', () => {
    loadTranslations({ 'severity.high': 'Élevée' });

    expect(severitySaid('HIGH')).toBe('Élevée');
  });

  it('says a severity it does not know as the feed states it', () => {
    expect(severitySaid('important')).toBe('important');
  });
});
