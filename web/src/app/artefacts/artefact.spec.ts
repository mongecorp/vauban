import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { Artefact } from './artefact';

const TEMPLATE = { method: 'GET', href: '/api/artefacts/{digest}' };
const DIGEST = `sha256:${'4f2a9c0e'.repeat(8)}`;
const READ = `/api/artefacts/${encodeURIComponent(DIGEST)}`;

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

function placement(repository: string, overrides: object = {}) {
  return {
    repository,
    tags: ['1.4.2'],
    pushedAt: '2026-12-01T09:00:00Z',
    isReleased: false,
    links: {
      promotionTargets: {
        method: 'GET',
        href: `/api/artefacts/${DIGEST}/promotion-targets?from=${repository}`,
      },
    },
    ...overrides,
  };
}

function artefact(overrides: object = {}) {
  return {
    digest: DIGEST,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    placements: [placement('team/app'), placement('released/app', { isReleased: true, tags: [] })],
    links: { self: { method: 'GET', href: READ } },
    ...overrides,
  };
}

describe('Artefact', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { artefact: TEMPLATE } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Artefact>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = artefact(), status = OK) {
    const fixture = TestBed.createComponent(Artefact);
    fixture.componentRef.setInput('digest', DIGEST);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: READ }).flush(answer, status);
    await settled(fixture);
    return fixture;
  }

  function page(fixture: ComponentFixture<Artefact>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function placements(fixture: ComponentFixture<Artefact>): string[] {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[aria-label="Held in"] li'),
    ).map((item) => item.textContent?.replace(/\s+/g, ' ').trim() ?? '');
  }

  it('reads the artefact at the address the home’s template gives for its digest', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain(DIGEST);
    expect(page(fixture)).toContain('application/vnd.oci.image.manifest.v1+json');
  });

  it('names each repository you may read that holds it, with its tags and when it was pushed', async () => {
    const fixture = await opened();

    expect(placements(fixture)).toEqual([
      expect.stringMatching(/team\/app.*1\.4\.2.*2026-12-01 09:00 UTC/),
      expect.stringMatching(/released\/app.*2026-12-01 09:00 UTC/),
    ]);
  });

  it('marks where it is held by an immutable repository as released', async () => {
    const fixture = await opened();

    expect(placements(fixture)[0]).not.toContain('Released');
    expect(placements(fixture)[1]).toContain('Released');
  });

  it('says no artefact you may read is known by the digest when the server knows none', async () => {
    const fixture = await opened(
      {
        type: 'about:blank',
        detail: 'No artefact you may read is known by this digest.',
        status: 404,
      },
      NOT_FOUND,
    );

    expect(page(fixture)).toContain('No artefact you may read is known by this digest.');
  });
});
