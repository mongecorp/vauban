import { clearTranslations, loadTranslations } from '@angular/localize';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import type { GrantForm as Form } from './grant-form';
import { expectFocusedAndBusy } from './sending.testing';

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

describe('GrantForm', () => {
  let GrantForm: typeof Form;

  beforeAll(async () => {
    vi.resetModules();
    ({ GrantForm } = await import('./grant-form'));
  });

  function reached(waiver: object): string {
    const fixture = TestBed.createComponent(GrantForm);
    fixture.componentRef.setInput('consequence', { waiver, covers: [], suppressedFindings: 0 });
    fixture.detectChanges();
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('names the repository a waiver on everything a repository holds reaches', () => {
    expect(
      reached({
        advisory: 'CVE-2026-1234',
        repository: 'team-a/api',
        scope: { kind: 'repository', repository: 'team-a/api' },
      }),
    ).toContain('It would waive CVE-2026-1234 for everything team-a/api holds.');
  });

  it('says under whose policy a waiver on another repository is granted', () => {
    expect(
      reached({
        advisory: 'CVE-2026-1234',
        repository: 'team-a/all',
        scope: { kind: 'repository', repository: 'team-a/api' },
      }),
    ).toContain(
      'It would waive CVE-2026-1234 for everything team-a/api holds, under team-a/all’s policy.',
    );
  });

  /** The form of a waiver a denial offers, justified, with `inputs` set by whoever shows it. */
  async function justified(inputs: Record<string, unknown>) {
    const fixture = TestBed.createComponent(GrantForm);
    fixture.componentRef.setInput('prefill', WAIVER);
    for (const [name, value] of Object.entries(inputs)) {
      fixture.componentRef.setInput(name, value);
    }
    fixture.componentInstance.grantForm.justification().value.set('Accepted until the upgrade.');
    fixture.detectChanges();
    await fixture.whenStable();
    return fixture;
  }

  function button(fixture: ComponentFixture<Form>, name: string) {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button'),
    ).find((candidate) => candidate.textContent?.trim() === name)!;
  }

  it('keeps the focus on a busy button while reviewing a waiver, and sends nothing more when pressed again', async () => {
    const fixture = await justified({ isReviewing: true });
    const considered = vi.fn();
    fixture.componentInstance.consider.subscribe(considered);
    const sending = button(fixture, 'Reviewing…');
    sending.focus();

    sending.click();
    await fixture.whenStable();

    expect(considered).not.toHaveBeenCalled();
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while granting a waiver, and sends nothing more when pressed again', async () => {
    const consequence = { waiver: WAIVER, covers: [], suppressedFindings: 0 };
    const fixture = await justified({ consequence, isGranting: true });
    const granted = vi.fn();
    fixture.componentInstance.grant.subscribe(granted);
    const sending = button(fixture, 'Granting…');
    sending.focus();

    sending.click();

    expect(granted).not.toHaveBeenCalled();
    expectFocusedAndBusy(sending);
  });
});
