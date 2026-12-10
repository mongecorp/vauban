import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Affected } from './affected';
import { FindAffected } from './find-affected';

const TEMPLATE = { method: 'GET', href: '/api/advisories/{id}/affected' };
const ADDRESS = '/api/advisories/CVE-2026-1234/affected';
const RELEASED = `sha256:${'ab'.repeat(32)}`;
const HELD = `sha256:${'cd'.repeat(32)}`;
const PARTIAL = `sha256:${'ef'.repeat(32)}`;

const OK = { status: 200, statusText: 'OK' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

const GHSA = { feed: 'GHSA', id: 'GHSA-7fh5-64p2-3v2j' };

function artefact(digest: string, repository: string, isReleased: boolean) {
  return { digest, repositories: [repository], isReleased, advisories: [GHSA] };
}

function answer(overrides: object = {}) {
  return {
    advisories: [
      { ...GHSA, isWithdrawn: false },
      { feed: 'Debian', id: 'DSA-5000-1', isWithdrawn: true },
    ],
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
          repositories: ['team/app'],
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

  function button(fixture: ComponentFixture<unknown>, within: string): HTMLButtonElement | null {
    return (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      `[aria-labelledby="${within}"] button`,
    );
  }

  it('reads what the advisory affects through the template the home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('CVE-2026-1234');
  });

  it('answers how many artefacts are affected, undetermined and unaffected', async () => {
    const fixture = await opened();

    expect(section(fixture, 'affected')).toContain('Affected: 2');
    expect(section(fixture, 'undetermined')).toContain('Undetermined: 3');
    expect(section(fixture, 'unaffected')).toContain('Unaffected: 40');
  });

  it('names each record the id resolves to, and says which its feed withdrew', async () => {
    const fixture = await opened();

    expect(section(fixture, 'records')).toMatch(/GHSA-7fh5-64p2-3v2j.*GHSA/);
    expect(section(fixture, 'records')).toMatch(/DSA-5000-1.*Debian.*withdrawn/);
  });

  it('lists each affected artefact, says it is released in words, and leads to it', async () => {
    const fixture = await opened();

    expect(section(fixture, 'affected')).toMatch(/released\/app.*Released.*GHSA-7fh5-64p2-3v2j/);
    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      '[aria-labelledby="affected"] a',
    );
    expect(link?.getAttribute('href')).toBe(`/supply/artefacts/${RELEASED}`);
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

  it('breaks the undetermined down by cause, those not yet analysed included', async () => {
    const fixture = await opened();

    expect(section(fixture, 'undetermined')).toMatch(/Not yet analysed: 2.*Partial composition: 1/);
  });

  it('lists each undetermined artefact with why it is undetermined', async () => {
    const fixture = await opened();

    expect(section(fixture, 'undetermined')).toMatch(/team\/app.*Partial composition/);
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
});

describe('FindAffected', () => {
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

    expect(navigated).toHaveBeenCalledWith(['/supply/affected', 'cve-2026-1234']);
  });
});
