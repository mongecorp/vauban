import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repository } from './repository';
import { RepositoryTrust } from './repository-trust';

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
const WORKFLOW = {
  workflow: 'https://github.com/acme/app/.github/workflows/release.yml',
  issuer: 'https://token.actions.githubusercontent.com',
};
const READABLE = {
  isReadable: true,
  key: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----',
  algorithm: 'ecdsa-p256',
  fingerprint: 'sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577',
};
const UNREADABLE = { isReadable: false };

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

  it('says which signers it trusts on any version tag, apart from those named exactly', async () => {
    const fixture = await opened((request) =>
      request.flush(trust({ signers: [SIGNER, WORKFLOW] }), OK),
    );

    const said = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll(
        '[aria-labelledby="trusted-signers"] li',
      ),
      (signer) => signer.textContent?.replace(/\s+/g, ' ').trim(),
    );
    expect(said).toEqual([
      `${SIGNER.identity} identity issued by ${SIGNER.issuer}`,
      `${WORKFLOW.workflow} workflow on any version tag, identity issued by ${WORKFLOW.issuer}`,
    ]);
  });

  it('says it trusts no signer, and what that means for a signature rule, when it names none', async () => {
    const fixture = await opened((request) => request.flush(trust({ signers: [] }), OK));

    expect(section(fixture)).toContain(
      'It trusts no signer, so a rule requiring a signature refuses everything pulled from it.',
    );
  });

  it('says nothing of trusting no signer when it trusts keys, which a signature rule accepts', async () => {
    const fixture = await opened((request) =>
      request.flush(trust({ signers: [], keys: [READABLE] }), OK),
    );

    expect(section(fixture)).not.toContain('It trusts no signer');
    expect(section(fixture)).toContain('1 public key trusted.');
  });

  it('names the only algorithms it accepts, where it narrowed them', async () => {
    const fixture = await opened((request) =>
      request.flush(trust({ algorithms: ['ecdsa-p384', 'ed25519'] }), OK),
    );

    expect(section(fixture)).toContain(
      'It accepts only signatures made with ECDSA P-384 and Ed25519.',
    );
  });

  it('says nothing of algorithms where it accepts every one Vauban verifies', async () => {
    const fixture = await opened((request) => request.flush(trust(), OK));

    expect(section(fixture)).not.toContain('It accepts only');
  });

  it('counts the public keys it trusts', async () => {
    const fixture = await opened((request) =>
      request.flush(trust({ keys: [READABLE, UNREADABLE] }), OK),
    );

    expect(section(fixture)).toContain('2 public keys trusted.');
  });

  it('shows each key by its algorithm and fingerprint, the key itself to open and copy', async () => {
    const fixture = await opened((request) => request.flush(trust({ keys: [READABLE] }), OK));

    const key = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-labelledby="trusted-signers"] details',
    );
    expect(key?.querySelector('summary')?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      `ECDSA P-256 key ${READABLE.fingerprint}`,
    );
    expect(key?.querySelector('pre')?.textContent).toContain('BEGIN PUBLIC KEY');
  });

  it('shows a key it cannot read as such, never leaving it out', async () => {
    const fixture = await opened((request) => request.flush(trust({ keys: [UNREADABLE] }), OK));

    expect(section(fixture)).toContain(
      'A key Vauban cannot read, declared before keys were checked.',
    );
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

describe("A repository's trust, read again for another repository", () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), RepositoryTrust],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { repositoryTrust: TRUST_OF } });
    await loading;
  });

  afterEach(() => server.verify());

  it('keeps the open repository’s answer when the previous one’s arrives late', async () => {
    const reader = TestBed.inject(RepositoryTrust);
    const first = reader.load('released/app');
    const asked = server.expectOne(TRUST);
    const second = reader.load('released/other');
    server.expectOne('/api/repository-trust/released/other').flush(
      {
        type: 'urn:vauban:problem:trust-unavailable',
        detail: 'The trust policy cannot be read for now.',
        status: 503,
      },
      UNAVAILABLE,
    );
    await second;

    asked.flush(trust(), OK);
    await first;

    expect([reader.trust(), reader.refusal()?.detail]).toEqual([
      undefined,
      'The trust policy cannot be read for now.',
    ]);
  });

  it('forgets the trust it read before when the next one is refused', async () => {
    const reader = TestBed.inject(RepositoryTrust);
    const first = reader.load('released/app');
    server.expectOne(TRUST).flush(trust(), OK);
    await first;

    const second = reader.load('released/other');
    server.expectOne('/api/repository-trust/released/other').flush(
      {
        type: 'urn:vauban:problem:trust-unavailable',
        detail: 'The trust policy cannot be read for now.',
        status: 503,
      },
      UNAVAILABLE,
    );
    await second;

    expect([reader.trust(), reader.refusal()?.detail]).toEqual([
      undefined,
      'The trust policy cannot be read for now.',
    ]);
  });
});
