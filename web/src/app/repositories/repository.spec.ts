import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repository } from './repository';

const LIST = { method: 'GET', href: '/api/repositories' };
const SELF = { method: 'GET', href: '/api/repositories/released/app' };

function summary(name: string, href: string) {
  return {
    name,
    kind: 'local',
    ecosystem: 'oci',
    isEnforcementEnabled: true,
    links: { self: { method: 'GET', href } },
  };
}

function settings(overrides: object = {}) {
  return {
    name: 'released/app',
    kind: 'local',
    ecosystem: 'oci',
    isEnforcementEnabled: true,
    isImmutable: true,
    retention: { keepDays: 90, keepLast: 10 },
    quota: { limitBytes: 10_737_418_240, usedBytes: 2_147_483_648 },
    upstream: null,
    resolutionOrder: [],
    links: { self: SELF },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

describe('Repository', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { repositories: LIST } });
    await loading;
  });

  afterEach(() => server.verify());

  async function opened(name: string, answer: object) {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', name);
    fixture.detectChanges();
    const listed = server.expectOne((request) => request.url === LIST.href);
    listed.flush(
      {
        repositories: [summary(`${name}-old`, '/api/repositories/other'), summary(name, SELF.href)],
      },
      OK,
    );
    await settled(fixture);
    server.expectOne({ method: 'GET', url: SELF.href }).flush(answer, OK);
    await settled(fixture);
    return { fixture, listed };
  }

  async function settled(fixture: ComponentFixture<Repository>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function setting(fixture: ComponentFixture<Repository>, term: string) {
    const terms = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('dt'));
    return terms
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.trim();
  }

  function text(fixture: ComponentFixture<Repository>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('reaches the repository by its name through the list, following the link it offers', async () => {
    const { listed } = await opened('released/app', settings());

    expect(listed.request.params.get('prefix')).toBe('released/app');
  });

  it('shows its enforcement, immutability, retention and quota', async () => {
    const { fixture } = await opened('released/app', settings());

    expect(setting(fixture, 'Enforcement')).toBe('Enforced');
    expect(setting(fixture, 'Tags')).toBe('Immutable');
    expect(setting(fixture, 'Retention')).toBe('Kept 90 days, the last 10 always');
    expect(setting(fixture, 'Quota')).toBe('2.0 GiB of 10.0 GiB held');
  });

  it('says a repository without a quota or retention has neither', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ quota: null, retention: { keepDays: null, keepLast: null }, isImmutable: false }),
    );

    expect(setting(fixture, 'Quota')).toBe('None');
    expect(setting(fixture, 'Retention')).toBe('Kept until deleted');
    expect(setting(fixture, 'Tags')).toBe('Movable');
  });

  it('shows a remote repository’s upstream', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'remote', upstream: 'registry-1.docker.io/library' }),
    );

    expect(setting(fixture, 'Upstream')).toBe('registry-1.docker.io/library');
  });

  it('shows a virtual repository’s resolution order, locals first and fixed', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: ['released/app', 'docker-hub'] }),
    );

    const order = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('ol li')).map(
      (member) => member.textContent?.trim(),
    );
    expect(order).toEqual(['released/app', 'docker-hub']);
    expect(text(fixture)).toContain('Local repositories always resolve before remote ones.');
  });

  it('says no repository is declared under a name the list does not hold', async () => {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', 'nowhere');
    fixture.detectChanges();
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
    await settled(fixture);

    expect(text(fixture)).toContain('No repository you may read is declared as nowhere.');
  });

  it('shows the server refusing the repository, in place', async () => {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', 'released/app');
    fixture.detectChanges();
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [summary('released/app', SELF.href)] }, OK);
    await settled(fixture);
    server
      .expectOne(SELF.href)
      .flush(
        { type: 'urn:vauban:problem:not-found', detail: 'No such repository.', status: 404 },
        NOT_FOUND,
      );
    await settled(fixture);

    expect(text(fixture)).toContain('No such repository.');
  });
});
