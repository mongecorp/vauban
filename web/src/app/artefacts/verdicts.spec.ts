import { clearTranslations, loadTranslations } from '@angular/localize';
import { unevaluableBecause, verdictChip, verdictSaid } from './verdicts';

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

  it('says an artefact whose composition is not recorded yet could not be judged for that reason', () => {
    expect(unevaluableBecause('composition-not-recorded')).toBe(
      'its composition is not recorded yet',
    );
  });

  it('says an artefact not matched yet could not be judged for that reason', () => {
    expect(unevaluableBecause('findings-not-matched')).toBe(
      'it is not matched against the advisories yet',
    );
  });

  it('says an artefact whose signatures are not read yet could not be judged for that reason', () => {
    expect(unevaluableBecause('attachments-not-read')).toBe(
      'its signatures and attestations are not read yet',
    );
  });

  it('says an artefact nothing evaluates any more could not be evaluated', () => {
    expect(verdictSaid('given-up').said).toBe('Could not be evaluated');
    expect(unevaluableBecause('matching-given-up')).toBe(
      'matching it against the advisories failed',
    );
  });

  it('says a signature beside its image is attached and not judged, with an icon of its own', () => {
    expect(verdictSaid('attached')).toEqual({
      said: 'Attached to an image — not judged',
      icon: 'lucidePaperclip',
    });
  });

  it('says an untranslated verdict in English, the source language', () => {
    expect(verdictSaid('compliant').said).toBe('Compliant');
  });

  it('draws a refusal, a pass and what is not settled on their own status surfaces, and the rest on none', () => {
    expect(verdictChip('non-compliant')).toContain('bg-refused-surface');
    expect(verdictChip('compliant')).toContain('bg-compliant-surface');
    expect(verdictChip('pending')).toContain('bg-undetermined-surface');
    expect(verdictChip('attached')).toBe('');
  });
});
