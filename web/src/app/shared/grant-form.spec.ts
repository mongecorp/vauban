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
    fixture.componentRef.setInput('consequence', {
      waiver: WAIVER,
      covers: [],
      moreCovered: 0,
      leavesOut: [],
      suppressedFindings,
    });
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

  function considered(consequence: object): HTMLElement {
    const fixture = TestBed.createComponent(GrantForm);
    fixture.componentRef.setInput('consequence', {
      waiver: WAIVER,
      covers: [],
      moreCovered: 0,
      leavesOut: [],
      suppressedFindings: 0,
      ...consequence,
    });
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  function read(page: HTMLElement): string {
    return (page.textContent ?? '').replace(/\s+/g, ' ');
  }

  function codes(page: HTMLElement): (string | null)[] {
    return Array.from(page.querySelectorAll('code')).map((code) => code.textContent);
  }

  function reached(waiver: object): string {
    return read(considered({ waiver }));
  }

  it('says it covers what comes from its advisory alone, published later too', () => {
    expect(read(considered({}))).toContain(
      'It also covers any other advisory that comes from CVE-2026-1234 alone, even one published after it is granted, until it expires.',
    );
  });

  it('names the advisory it leaves out, which concerns other CVEs too', () => {
    const page = considered({ leavesOut: ['DSA-5000-1'] });

    expect(read(page)).toContain(
      'It doesn’t cover DSA-5000-1, which also concerns other CVEs: waive that one by its own id.',
    );
    expect(codes(page)).toContain('DSA-5000-1');
  });

  it('names each advisory it leaves out when there are several', () => {
    const page = considered({ leavesOut: ['DSA-5000-1', 'DSA-5001-1', 'DSA-5002-1'] });

    expect(read(page)).toContain(
      'It doesn’t cover DSA-5000-1, DSA-5001-1, or DSA-5002-1, which also concern other CVEs: waive each by its own id.',
    );
    expect(codes(page).slice(-3)).toEqual(['DSA-5000-1', 'DSA-5001-1', 'DSA-5002-1']);
  });

  it('says nothing of leaving out when it leaves out none', () => {
    expect(read(considered({ leavesOut: [] }))).not.toContain('It doesn’t cover');
  });

  it('counts the advisories it covers beyond those it names', () => {
    expect(read(considered({ moreCovered: 3989 }))).toContain(
      'Covers 3,989 more advisories, none found in what it waives.',
    );
    expect(read(considered({ moreCovered: 1 }))).toContain(
      'Covers 1 more advisory, not found in what it waives.',
    );
  });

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
});
