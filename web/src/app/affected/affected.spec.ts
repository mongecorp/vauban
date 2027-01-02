import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Affected } from './affected';
import { FindAffected } from './find-affected';
import { pressWhileBusy } from '@shared/sending.testing';

const TEMPLATE = { method: 'GET', href: '/api/advisories/{id}/affected' };
const ADDRESS = '/api/advisories/CVE-2026-1234/affected';
const RELEASED = `sha256:${'ab'.repeat(32)}`;
const HELD = `sha256:${'cd'.repeat(32)}`;
const PARTIAL = `sha256:${'ef'.repeat(32)}`;

const OK = { status: 200, statusText: 'OK' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

const GHSA = { feed: 'GHSA', id: 'GHSA-7fh5-64p2-3v2j' };

const IMAGE = 'application/vnd.oci.image.manifest.v1+json';
const TARBALL = 'application/vnd.vauban.npm.tarball+gzip';

function tagged(repository: string, ...tags: string[]) {
  return { repository, mediaType: IMAGE, tags };
}

function artefact(digest: string, repository: string, isReleased: boolean) {
  return { digest, placements: [tagged(repository, '1.0')], isReleased, advisories: [GHSA] };
}

function answer(overrides: object = {}) {
  return {
    advisories: [
      { ...GHSA, isWithdrawn: false, isNoLongerListed: false },
      { feed: 'Debian', id: 'DSA-5000-1', isWithdrawn: true, isNoLongerListed: false },
    ],
    moreAdvisories: 0,
    affected: {
      count: 2,
      artefacts: [artefact(RELEASED, 'released/app', true)],
      links: { next: { method: 'GET', href: `${ADDRESS}?affectedAfter=released:${RELEASED}` } },
    },
    undetermined: {
      count: 3,
      causes: [
        { cause: 'not-analysed', count: 2 },
        { cause: 'partial-composition', count: 1 },
      ],
      artefacts: [
        {
          digest: PARTIAL,
          placements: [
            {
              repository: 'npm/team',
              mediaType: TARBALL,
              package: { name: 'left-pad', version: '1.0.0' },
              tags: ['latest'],
            },
          ],
          isReleased: false,
          cause: 'partial-composition',
        },
      ],
      links: {},
    },
    unaffected: { count: 40 },
    ...overrides,
  };
}

describe('Affected', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { affected: TEMPLATE } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<unknown>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answered: object = answer(), status = OK) {
    const fixture = TestBed.createComponent(Affected);
    fixture.componentRef.setInput('id', 'CVE-2026-1234');
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: ADDRESS }).flush(answered, status);
    await settled(fixture);
    return fixture;
  }

  function section(fixture: ComponentFixture<unknown>, id: string): string {
    return (
      (fixture.nativeElement as HTMLElement)
        .querySelector(`[aria-labelledby="${id}"]`)
        ?.textContent?.replace(/\s+/g, ' ') ?? ''
    );
  }

  function text(fixture: ComponentFixture<unknown>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function figures(fixture: ComponentFixture<unknown>): string[] {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll(
        '[aria-label="What it affects"] > div',
      ),
      (figure) => wordsOf(withSigns(figure)),
    );
  }

  /** Each piece of text in `element`, apart as a person reads it however it is laid out. */
  function wordsOf(element: Element): string {
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    const pieces: string[] = [];
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      pieces.push(node.textContent ?? '');
    }
    return pieces.join(' ').replace(/\s+/g, ' ').trim();
  }

  function records(fixture: ComponentFixture<unknown>): string[] {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[aria-label="Records"] li'),
      (record) => (record.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  function button(fixture: ComponentFixture<unknown>, within: string): HTMLButtonElement | null {
    return (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      `[aria-labelledby="${within}"] button`,
    );
  }

  it('keeps the question and shows the answer’s shape while it is read', async () => {
    const fixture = TestBed.createComponent(Affected);
    fixture.componentRef.setInput('id', 'CVE-2026-1234');
    fixture.detectChanges();

    const element = fixture.nativeElement as HTMLElement;
    expect(element.querySelector('#affected-id')).not.toBeNull();
    expect(element.querySelectorAll('hlm-skeleton').length).toBeGreaterThan(0);
    server.expectOne({ method: 'GET', url: ADDRESS }).flush(answer(), OK);
    await settled(fixture);
    expect(element.querySelectorAll('hlm-skeleton')).toHaveLength(0);
  });

  it('marks a released artefact with the chip every list uses', async () => {
    const fixture = await opened();

    const released = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('span'),
    ).find((span) => span.textContent?.trim() === 'Released');
    expect(released?.className).toContain('rounded border px-1.5 text-xs');
  });

  it('reads what the advisory affects through the template the home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('CVE-2026-1234');
  });

  it('answers how many artefacts are affected, undetermined and unaffected, side by side', async () => {
    const fixture = await opened();

    expect(figures(fixture)).toEqual([
      '✕ Affected 2',
      '? Undetermined — cannot tell 3 2 Not yet analysed 1 Partial composition',
      '✓ Unaffected 40 Held, of complete composition, and not found affected.',
    ]);
  });

  it('says under the affected count that several artefacts judged on a supplied SBOM are not searched', async () => {
    const fixture = await opened(answer({ judgedOnSupplied: 3 }));

    expect(figures(fixture)[0]).toBe(
      '✕ Affected 2 3 artefacts judged on a supplied SBOM are not searched here; each one’s page shows its findings from that SBOM.',
    );
  });

  it('says under the affected count that one artefact judged on a supplied SBOM is not searched', async () => {
    const fixture = await opened(answer({ judgedOnSupplied: 1 }));

    expect(figures(fixture)[0]).toBe(
      '✕ Affected 2 1 artefact judged on a supplied SBOM is not searched here; its page shows its findings from that SBOM.',
    );
  });

  it('names each record the id resolves to on one line, and says which its feed withdrew', async () => {
    const fixture = await opened();

    expect(records(fixture)).toEqual([
      'GHSA-7fh5-64p2-3v2j GHSA',
      'DSA-5000-1 Debian withdrawn by its feed',
    ]);
  });

  it.each([
    [1, 'and 1 more advisory, not found in an artefact you read'],
    [3729, 'and 3,729 more advisories, none found in an artefact you read'],
  ])('counts the records it does not list: %i', async (moreAdvisories, said) => {
    const fixture = await opened(answer({ moreAdvisories }));

    expect(records(fixture).at(-1)).toBe(said);
  });

  it('says in words which record its feed no longer lists, beside one another feed still lists', async () => {
    const fixture = await opened(
      answer({
        advisories: [
          { ...GHSA, isWithdrawn: false, isNoLongerListed: true },
          { feed: 'OSV', id: 'GHSA-7fh5-64p2-3v2j', isWithdrawn: false, isNoLongerListed: false },
        ],
      }),
    );

    expect(records(fixture)).toEqual([
      'GHSA-7fh5-64p2-3v2j GHSA no longer listed by its feed',
      'GHSA-7fh5-64p2-3v2j OSV',
    ]);
  });

  it('says only that its feed withdrew a record its feed also no longer lists', async () => {
    const fixture = await opened(
      answer({ advisories: [{ ...GHSA, isWithdrawn: true, isNoLongerListed: true }] }),
    );

    expect(records(fixture)).toEqual(['GHSA-7fh5-64p2-3v2j GHSA withdrawn by its feed']);
  });

  it('keeps the question on the answer, holding the id asked', async () => {
    const fixture = await opened();

    expect(
      (fixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>('#affected-id')?.value,
    ).toBe('CVE-2026-1234');
  });

  it('asks again about another id from the answer', async () => {
    const navigated = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    const fixture = await opened();
    const element = fixture.nativeElement as HTMLElement;
    const input = element.querySelector<HTMLInputElement>('#affected-id');
    input!.value = 'CVE-2026-9999';
    input!.dispatchEvent(new Event('input'));
    element.querySelector('form')!.dispatchEvent(new Event('submit'));

    expect(navigated).toHaveBeenCalledWith(['/affected', 'CVE-2026-9999']);
  });

  it('names how old the advisory feeds are, before the answer, while they are stale', async () => {
    const homeLoaded = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({
      affordances: { affected: TEMPLATE, overview: { method: 'GET', href: '/api/overview' } },
    });
    await homeLoaded;
    const fixture = TestBed.createComponent(Affected);
    fixture.componentRef.setInput('id', 'CVE-2026-1234');
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: ADDRESS }).flush(answer(), OK);
    server.expectOne('/api/overview').flush({
      health: {
        feed: { ageSeconds: 345600, thresholdSeconds: 86400, isBreaching: true },
        outbox: { ageSeconds: 3, thresholdSeconds: 900, isBreaching: false },
        unevaluatedPulls: { count: 0, threshold: 0, isBreaching: false },
        unavailablePulls: { count: 0, threshold: 0, isBreaching: false },
        degraded: [{ layer: 'advisoryFeeds', forSeconds: 259200 }],
      },
    });
    await settled(fixture);

    const element = fixture.nativeElement as HTMLElement;
    const banner = element.querySelector('vb-banner');
    expect(banner?.textContent?.replace(/\s+/g, ' ')).toContain(
      'Degraded: advisory feeds, for 3 d',
    );
    expect(
      banner!.compareDocumentPosition(element.querySelector('h1')!) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    sessionStorage.clear();
  });

  it('lists each affected artefact, says it is released in words, and leads to it', async () => {
    const fixture = await opened();

    expect(section(fixture, 'affected')).toMatch(/released\/app.*Released.*GHSA-7fh5-64p2-3v2j/);
    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      '[aria-labelledby="affected"] a',
    );
    expect(link?.getAttribute('href')).toBe(`/artefacts/${RELEASED}`);
  });

  it('names an image by each repository holding it and its tags there', async () => {
    const held = {
      ...artefact(HELD, 'team/app', false),
      placements: [tagged('team/app', '1.0', 'latest'), tagged('team/base', '3.2')],
    };
    const fixture = await opened(answer({ affected: { count: 1, artefacts: [held], links: {} } }));

    const row = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-labelledby="affected"] li',
    );
    expect(wordsOf(row!)).toMatch(/^team\/app 1\.0 latest team\/base 3\.2 sha256:/);
  });

  it('names a package by its version and the repository holding it', async () => {
    const fixture = await opened();

    const row = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-labelledby="undetermined"] li',
    );
    expect(wordsOf(row!)).toMatch(/^left-pad@1\.0\.0 in npm\/team latest sha256:/);
  });

  it('shows more affected artefacts by following the link the answer offers', async () => {
    const fixture = await opened();

    button(fixture, 'affected')?.click();
    server.expectOne({ method: 'GET', url: `${ADDRESS}?affectedAfter=released:${RELEASED}` }).flush(
      answer({
        affected: { count: 2, artefacts: [artefact(HELD, 'team/app', false)], links: {} },
      }),
      OK,
    );
    await settled(fixture);

    expect(section(fixture, 'affected')).toMatch(/released\/app.*team\/app/);
    expect(button(fixture, 'affected')).toBeNull();
  });

  it('reads the next affected once while it waits, and says so on its button', async () => {
    const fixture = await opened();

    button(fixture, 'affected')?.click();
    await settled(fixture);
    pressWhileBusy(button(fixture, 'affected') ?? undefined);
    server
      .expectOne({ method: 'GET', url: `${ADDRESS}?affectedAfter=released:${RELEASED}` })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);
  });

  it('breaks the undetermined down by cause, those not yet analysed included', async () => {
    const fixture = await opened();

    expect(figures(fixture)[1]).toContain('2 Not yet analysed 1 Partial composition');
  });

  it('lists each undetermined artefact with why it is undetermined', async () => {
    const fixture = await opened();

    expect(section(fixture, 'undetermined')).toMatch(/left-pad@1\.0\.0.*Partial composition/);
  });

  it('shows only the count of a group that lists no artefact, without a heading', async () => {
    const fixture = await opened(
      answer({
        affected: { count: 0, artefacts: [], links: {} },
        undetermined: {
          count: 2,
          causes: [{ cause: 'not-analysed', count: 2 }],
          artefacts: [],
          links: {},
        },
      }),
    );

    expect((fixture.nativeElement as HTMLElement).querySelectorAll('h2')).toHaveLength(0);
    expect(figures(fixture).slice(0, 2)).toEqual([
      '✕ Affected 0',
      '? Undetermined — cannot tell 2 2 Not yet analysed',
    ]);
  });

  it('says no feed knows an id it resolves to no record', async () => {
    const fixture = await opened(
      answer({
        advisories: [],
        affected: { count: 0, artefacts: [], links: {} },
        undetermined: { count: 0, causes: [], artefacts: [], links: {} },
        unaffected: { count: 0 },
      }),
    );

    expect(text(fixture)).toContain('No feed knows CVE-2026-1234.');
  });

  it('shows the refusal when the caller may not ask', async () => {
    const fixture = await opened(
      {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
      FORBIDDEN,
    );

    expect(text(fixture)).toContain('Only an install administrator may do this.');
  });

  it('says Find affected is not offered, and asks nothing, when the home offers none', async () => {
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: {} });
    await loading;
    const fixture = TestBed.createComponent(Affected);
    fixture.componentRef.setInput('id', 'CVE-2026-1234');
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('Find affected is not offered to you.');
  });

  it('says it cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Affected);
    fixture.componentRef.setInput('id', 'CVE-2026-1234');
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'What the advisory affects cannot be read for now. Try again in a moment.',
    );
  });
});

describe('FindAffected', () => {
  it('shows the forms an advisory id may take', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const fixture = TestBed.createComponent(FindAffected);
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).textContent?.replace(/\s+/g, ' ')).toContain(
      'For example CVE-2026-1234, GHSA-7fh5-64p2-3v2j, or a feed’s own id.',
    );
  });

  it('asks about the id typed in', async () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const router = TestBed.inject(Router);
    const navigated = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    const fixture = TestBed.createComponent(FindAffected);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    const input = element.querySelector<HTMLInputElement>('input');
    input!.value = ' cve-2026-1234 ';
    input!.dispatchEvent(new Event('input'));
    element.querySelector('form')!.dispatchEvent(new Event('submit'));

    expect(navigated).toHaveBeenCalledWith(['/affected', 'cve-2026-1234']);
  });
});
