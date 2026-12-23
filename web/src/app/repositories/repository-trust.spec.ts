import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repository } from './repository';

const LIST = { method: 'GET', href: '/api/repositories' };
const SELF = { method: 'GET', href: '/api/repositories/released/app' };
const TRUST_OF = { method: 'GET', href: '/api/repository-trust/{+name}' };
const TRUST = '/api/repository-trust/released/app';

const OK = { status: 200, statusText: 'OK' };
const UNAVAILABLE = { status: 503, statusText: 'Service Unavailable' };

const SIGNER = {
  identity: 'https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main',
  issuer: 'https://token.actions.githubusercontent.com',
};
const KEY =
  '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----';

function trust(overrides: object = {}) {
  return {
    repository: 'released/app',
    version: 1,
    signers: [SIGNER],
    keys: [],
    links: { self: { method: 'GET', href: TRUST } },
    ...overrides,
  };
}

const SETTINGS = {
  name: 'released/app',
  kind: 'local',
  ecosystem: 'oci',
  isEnforcementEnabled: false,
  isEnforcementDeclared: false,
  isImmutable: true,
  isRetired: false,
  upstream: null,
  resolutionOrder: [],
  withheldMembers: 0,
  links: { self: SELF },
};

describe('Repository, whom it trusts to sign', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server
      .expectOne('/api')
      .flush({ affordances: { repositories: LIST, repositoryTrust: TRUST_OF } });
    await loading;
  });

  afterEach(() => server.verify());

  async function opened(answer: (request: ReturnType<HttpTestingController['expectOne']>) => void) {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', 'released/app');
    fixture.detectChanges();
    server
      .expectOne((request) => request.url === LIST.href)
      .flush(
        {
          repositories: [
            {
              name: 'released/app',
              kind: 'local',
              ecosystem: 'oci',
              isEnforcementEnabled: false,
              links: { self: SELF },
            },
          ],
        },
        OK,
      );
    await settled(fixture);
    server.expectOne({ method: 'GET', url: SELF.href }).flush(SETTINGS, OK);
    await settled(fixture);
    answer(server.expectOne({ method: 'GET', url: TRUST }));
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Repository>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function section(fixture: ComponentFixture<Repository>) {
    const element = (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
      '[aria-labelledby="trusted-signers"]',
    );
    return (element?.textContent ?? '').replace(/\s+/g, ' ');
  }

  it('names each signer it trusts, with the issuer that vouches for it', async () => {
    const fixture = await opened((request) => request.flush(trust(), OK));

    expect(section(fixture)).toContain('Signers it trusts');
    expect(section(fixture)).toContain(SIGNER.identity);
    expect(section(fixture)).toContain(`identity issued by ${SIGNER.issuer}`);
  });

  it('says it trusts no signer, and what that means for a signature rule, when it names none', async () => {
    const fixture = await opened((request) => request.flush(trust({ signers: [] }), OK));

    expect(section(fixture)).toContain(
      'It trusts no signer, so a rule requiring a signature refuses everything pulled from it.',
    );
  });

  it('counts the public keys it keeps, says none yet checks a signature, and shows each one', async () => {
    const fixture = await opened((request) => request.flush(trust({ keys: [KEY, KEY] }), OK));

    expect(section(fixture)).toContain('2 public keys kept, not yet used to check a signature.');
    const shown = (fixture.nativeElement as HTMLElement).querySelectorAll(
      '[aria-labelledby="trusted-signers"] details pre',
    );
    expect(shown.length).toBe(2);
    expect(shown[0].textContent).toContain('BEGIN PUBLIC KEY');
  });

  it('asks nothing of the trust of a repository no one declared', async () => {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', 'released/app');
    fixture.detectChanges();
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
    await settled(fixture);

    server.expectNone({ method: 'GET', url: TRUST });
  });

  it('refuses in its own section when the trust policy cannot be read, and keeps the settings', async () => {
    const fixture = await opened((request) =>
      request.flush(
        {
          type: 'urn:vauban:problem:trust-unavailable',
          detail: 'The trust policy cannot be read for now.',
          status: 503,
        },
        UNAVAILABLE,
      ),
    );

    expect(section(fixture)).toContain('The trust policy cannot be read for now.');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Immutable');
  });
});
