import { clearTranslations, loadTranslations } from '@angular/localize';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import type { GrantForm as Form } from './grant-form';
import { expectFocusedAndBusy } from './sending.testing';

const WAIVER = {
  advisory: 'CVE-2026-1234',
  repository: 'team-a/api',
  scope: { kind: 'finding' as const, artefact: 'sha256:4f2a', component: 'pkg:npm/rxjs@7.8.1' },
};

/** The latest day the server lets a waiver last to. */
const LATEST = '2099-03-24';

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
    fixture.componentRef.setInput('latestExpiry', LATEST);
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
    fixture.componentRef.setInput('latestExpiry', LATEST);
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

  /** The form of a waiver a denial offers, justified, with `inputs` set by whoever shows it. */
  async function justified(inputs: Record<string, unknown>) {
    const fixture = TestBed.createComponent(GrantForm);
    fixture.componentRef.setInput('latestExpiry', LATEST);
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

  function expiry(fixture: ComponentFixture<Form>) {
    return (fixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>(
      '#waiver-expiry',
    )!;
  }

  /** What a screen reader reads with the expiry, after its name. */
  function describing(fixture: ComponentFixture<Form>): string {
    return (expiry(fixture).getAttribute('aria-describedby') ?? '')
      .split(' ')
      .map((id) => document.getElementById(id)?.textContent?.trim())
      .join(' ');
  }

  async function expiring(fixture: ComponentFixture<Form>, day: string) {
    expiry(fixture).value = day;
    expiry(fixture).dispatchEvent(new Event('input'));
    await fixture.whenStable();
  }

  it('says the reviewed waiver no longer stands once a field is edited', async () => {
    const consequence = { waiver: WAIVER, covers: [], suppressedFindings: 0 };
    const fixture = await justified({ consequence });
    const edited = vi.fn();
    fixture.componentInstance.edited.subscribe(edited);

    expiry(fixture).dispatchEvent(new Event('change', { bubbles: true }));

    expect(edited).toHaveBeenCalledOnce();
  });

  it('says with the expiry the latest day a waiver may last to, before one is chosen', async () => {
    const fixture = await justified({});

    expect(describing(fixture)).toContain(
      'It ends at 00:00 UTC on that day, 2099-03-24 at the latest.',
    );
  });

  it('refuses at Review an expiry past the latest day, by its field, which takes the focus', async () => {
    const fixture = await justified({});
    const considered = vi.fn();
    fixture.componentInstance.consider.subscribe(considered);
    await expiring(fixture, '2099-03-25');

    button(fixture, 'Review').click();
    await fixture.whenStable();

    expect(considered).not.toHaveBeenCalled();
    expect(expiry(fixture).getAttribute('aria-invalid')).toBe('true');
    expect(describing(fixture)).toContain('Choose 2099-03-24 or earlier.');
    expect(document.activeElement).toBe(expiry(fixture));
  });

  it('reviews a waiver that lasts to the latest day', async () => {
    const fixture = await justified({});
    const considered = vi.fn();
    fixture.componentInstance.consider.subscribe(considered);
    await expiring(fixture, LATEST);

    button(fixture, 'Review').click();
    await fixture.whenStable();

    expect(considered).toHaveBeenCalledWith(WAIVER);
  });

  /** The form once the server refused to grant the waiver reviewed, as `type`, saying `detail`. */
  async function refusedAtGrant(type: string, detail: string) {
    const consequence = { waiver: WAIVER, covers: [], suppressedFindings: 0 };
    const fixture = await justified({ consequence });
    fixture.componentRef.setInput('refusal', { type, detail, status: 422 });
    await fixture.whenStable();
    return fixture;
  }

  it.each([
    ['urn:vauban:problem:waiver-beyond-cap', 'A waiver may last 90 days at most.'],
    ['urn:vauban:problem:waiver-already-expired', 'A waiver must expire in the future.'],
  ])('says by the expiry that Grant refused it (%s), with no code', async (type, detail) => {
    const fixture = await refusedAtGrant(type, detail);

    expect(expiry(fixture).getAttribute('aria-invalid')).toBe('true');
    expect(describing(fixture)).toContain(detail);
    expect(document.activeElement).toBe(expiry(fixture));
    expect(read(fixture.nativeElement as HTMLElement)).not.toContain('urn:');
  });

  it('no longer says the expiry is refused once it is edited', async () => {
    const fixture = await refusedAtGrant(
      'urn:vauban:problem:waiver-already-expired',
      'A waiver must expire in the future.',
    );

    await expiring(fixture, '2099-01-05');

    expect(expiry(fixture).getAttribute('aria-invalid')).not.toBe('true');
    expect(describing(fixture)).not.toContain('A waiver must expire in the future.');
  });

  it('keeps a refusal that is not about the expiry apart from it, with its code', async () => {
    const fixture = await refusedAtGrant(
      'urn:vauban:problem:waiver-refused',
      'You may not waive in this repository.',
    );

    expect(describing(fixture)).not.toContain('You may not waive in this repository.');
    expect(read(fixture.nativeElement as HTMLElement)).toContain(
      'urn:vauban:problem:waiver-refused',
    );
  });
});
