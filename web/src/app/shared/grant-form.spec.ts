import { clearTranslations, loadTranslations } from '@angular/localize';
import { TestBed } from '@angular/core/testing';
import type { GrantForm as Form } from './grant-form';

const WAIVER = {
  advisory: 'CVE-2026-1234',
  repository: 'team-a/api',
  scope: { kind: 'finding' as const, artefact: 'sha256:4f2a', component: 'pkg:npm/rxjs@7.8.1' },
};

describe('GrantForm, translated', () => {
  let GrantForm: typeof Form;

  beforeAll(async () => {
    loadTranslations({
      'waiver.suppresses':
        '{VAR_PLURAL, plural, =0 {Elle ne supprimerait aucun constat.} =1 {Elle supprimerait 1 constat.} other {Elle supprimerait {INTERPOLATION} constats.}}',
    });
    vi.resetModules();
    ({ GrantForm } = await import('./grant-form'));
  });
  afterAll(() => clearTranslations());

  function shown(suppressedFindings: number): string {
    const fixture = TestBed.createComponent(GrantForm);
    fixture.componentRef.setInput('consequence', { waiver: WAIVER, suppressedFindings });
    fixture.detectChanges();
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('says that a waiver would suppress no finding in the translation keyed on its stable id', () => {
    expect(shown(0)).toContain('Elle ne supprimerait aucun constat.');
  });

  it('says that a waiver would suppress one finding in the translation keyed on its stable id', () => {
    expect(shown(1)).toContain('Elle supprimerait 1 constat.');
  });

  it('says how many findings a waiver would suppress in the translation keyed on its stable id', () => {
    expect(shown(3)).toContain('Elle supprimerait 3 constats.');
  });
});
