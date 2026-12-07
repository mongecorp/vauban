import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Denial } from './denial';

const TEMPLATE = { method: 'GET', href: '/api/denials/{reference}' };
const REFERENCE = 'dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6';
const ARTEFACT = 'sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e';
const OPENSSL = 'pkg:deb/debian/openssl@3.0.1';

const PREFILL = {
  advisory: 'CVE-2026-1234',
  scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
  repository: 'team/app',
};

function denial(overrides: object = {}) {
  return {
    reference: REFERENCE,
    rule: 'no-critical',
    ruleAuthor: 'alice',
    ruleModifiedAt: '2026-03-02T09:00:00Z',
    advisory: 'CVE-2026-1234',
    component: OPENSSL,
    path: '/var/lib/dpkg/status',
    severity: 'critical',
    fixedVersion: '3.0.2',
    repository: 'team/app',
    artefact: ARTEFACT,
    advisorySet: 7,
    standing: { state: 'stands' },
    links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` } },
    ...overrides,
  };
}

const WAIVE = { method: 'POST', href: '/api/waivers', prefill: PREFILL };

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

describe('Denial', () => {
  let clipboard: { copy: ReturnType<typeof vi.fn> };
  let server: HttpTestingController;

  beforeEach(() => {
    clipboard = { copy: vi.fn().mockReturnValue(true) };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: Clipboard, useValue: clipboard },
      ],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function served(affordances: object = { denial: TEMPLATE }) {
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  async function opened(answer: object = denial(), status = OK) {
    await served();
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(answer, status);
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Denial>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Denial>) {
    return (fixture.nativeElement as HTMLElement).textContent?.replace(/\s+/g, ' ') ?? '';
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLElement>('button, a')).find(
      (element) =>
        element.getAttribute('aria-label') === name || element.textContent?.trim() === name,
    );
  }

  it('reaches the denial by expanding the template the API home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain(REFERENCE);
  });

  it('leads with the remedy when a fixed version exists', async () => {
    const fixture = await opened();

    const remedy = document.querySelector('[aria-labelledby="remedy"]')?.textContent ?? '';
    expect(remedy.replace(/\s+/g, ' ')).toContain(`Upgrade ${OPENSSL} to 3.0.2`);
    expect(remedy).toContain('Fixes CVE-2026-1234 and clears this refusal.');
    expect(text(fixture).indexOf('Upgrade')).toBeLessThan(text(fixture).indexOf('no-critical'));
  });

  it('says plainly that no fixed version exists when there is none', async () => {
    const fixture = await opened(denial({ fixedVersion: null }));

    expect(text(fixture)).toContain(`No fixed version of ${OPENSSL} exists yet.`);
  });

  it('names the finding, the rule and who set the rule when', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('CVE-2026-1234 · critical');
    expect(text(fixture)).toContain('no-critical');
    expect(text(fixture)).toContain('alice · last modified 2026-03-02');
    expect(text(fixture)).toContain('advisory set 7');
  });

  it('offers whoever may waive a waiver of the finding, carrying what the server prefilled', async () => {
    const fixture = await opened(
      denial({ links: { self: { method: 'GET', href: '/x' }, waive: WAIVE } }),
    );
    const router = TestBed.inject(Router);
    const navigate = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);

    control('Grant a waiver of this finding')!.click();
    await settled(fixture);

    expect(navigate).toHaveBeenCalledWith('/supply/waivers', { state: { prefill: PREFILL } });
  });

  it('without waive, names who may grant one and copies a summary to send them', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('A waiver may be granted by anyone holding waive on team/app.');
    expect(control('Grant a waiver of this finding')).toBeUndefined();
    control('Copy summary to send')!.click();
    const summary = clipboard.copy.mock.calls[0][0] as string;
    expect(summary).toContain(REFERENCE);
    expect(summary).toContain('no-critical');
    expect(summary).toContain(`CVE-2026-1234 in ${OPENSSL}`);
  });

  it('says a superseded refusal stood then, and what the verdict is now', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 8 } },
      }),
    );

    expect(text(fixture)).toContain(
      'This refusal stood under advisory set 7. The artefact is now compliant, under advisory set 8.',
    );
  });

  it('says so when whether the refusal still stands is not known', async () => {
    const fixture = await opened(denial({ standing: { state: 'unknown' } }));

    expect(text(fixture)).toContain(
      'Whether this refusal still stands is not known: the artefact has not been judged again since its inputs changed.',
    );
  });

  it('shows the server’s answer for a reference it knows nothing about', async () => {
    const fixture = await opened(
      {
        type: 'urn:vauban:problem:denial-unknown',
        detail: 'No denial you may read is known under this reference.',
        status: 404,
      },
      NOT_FOUND,
    );

    expect(text(fixture)).toContain('No denial you may read is known under this reference.');
  });

  it('says so when this install serves no denials, and asks for none', async () => {
    await served({});
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('This install serves no denials.');
  });
});
