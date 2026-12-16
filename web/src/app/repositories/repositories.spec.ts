import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repositories } from './repositories';

const LIST = { method: 'GET', href: '/api/repositories' };

const RELEASED = {
  name: 'released/app',
  kind: 'local',
  ecosystem: 'oci',
  isEnforcementEnabled: true,
  links: { self: { method: 'GET', href: '/api/repositories/released/app' } },
};

const DOCKER_HUB = {
  name: 'docker-hub',
  kind: 'remote',
  ecosystem: 'oci',
  isEnforcementEnabled: false,
  links: { self: { method: 'GET', href: '/api/repositories/docker-hub' } },
};

const OK = { status: 200, statusText: 'OK' };
const BAD_REQUEST = { status: 400, statusText: 'Bad Request' };

describe('Repositories', () => {
  let server: HttpTestingController;

  async function served(affordances: object) {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  afterEach(() => server.verify());

  async function opened(answer: object = { repositories: [DOCKER_HUB, RELEASED] }) {
    const fixture = TestBed.createComponent(Repositories);
    fixture.detectChanges();
    server.expectOne((request) => request.url === LIST.href).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Repositories>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Repositories>) {
    return (fixture.nativeElement as HTMLElement).textContent ?? '';
  }

  function field(fixture: ComponentFixture<Repositories>, label: string) {
    const element = fixture.nativeElement as HTMLElement;
    const labelled = Array.from(element.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return element.querySelector(`#${labelled!.htmlFor}`) as HTMLInputElement & HTMLSelectElement;
  }

  function choose(fixture: ComponentFixture<Repositories>, label: string, value: string) {
    const control = field(fixture, label);
    control.value = value;
    control.dispatchEvent(new Event(control.tagName === 'SELECT' ? 'change' : 'input'));
  }

  it('lists the repositories the home leads to, each linking to its page', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    const links = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLAnchorElement>('tbody a'),
    ).map((link) => [link.textContent?.trim(), link.getAttribute('href')]);
    expect(links).toEqual([
      ['docker-hub', '/supply/repositories/docker-hub'],
      ['released/app', '/supply/repositories/released/app'],
    ]);
  });

  it('says in words whether each repository enforces its policy', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    const rows = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr'),
    ).map((row) => Array.from(row.querySelectorAll('td'), (cell) => cell.textContent?.trim()));
    expect(rows).toEqual([
      ['docker-hub', 'Remote', 'OCI', 'Not enforced'],
      ['released/app', 'Local', 'OCI', 'Enforced'],
    ]);
  });

  it('says every repository is shown while no filter is in force', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    expect(text(fixture)).toContain('Showing every repository you may read.');
  });

  it('states each filter in force, so a narrowed list never looks whole', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    choose(fixture, 'Name starts with', 'released/');
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [RELEASED] }, OK);
    await settled(fixture);
    choose(fixture, 'Kind', 'local');
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [RELEASED] }, OK);
    await settled(fixture);
    choose(fixture, 'Enforcement', 'enabled');
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [RELEASED] }, OK);
    await settled(fixture);

    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'Showing repositories whose name starts with “released/”, Local, enforced.',
    );
  });

  it('shows rows of skeleton while the list is read', async () => {
    await served({ repositories: LIST });

    const fixture = TestBed.createComponent(Repositories);
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).querySelectorAll('hlm-skeleton')).toHaveLength(4);
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
  });

  it('marks a repository no longer declared, in words', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({ repositories: [{ ...RELEASED, isRetired: true }] });

    expect(text(fixture)).toContain('No longer declared');
  });

  it('narrows the list by kind as the server filters it', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    choose(fixture, 'Kind', 'remote');

    const narrowed = server.expectOne((request) => request.url === LIST.href);
    expect(narrowed.request.params.get('kind')).toBe('remote');
    narrowed.flush({ repositories: [DOCKER_HUB] }, OK);
    await settled(fixture);
    expect(text(fixture)).not.toContain('released/app');
  });

  it('narrows the list by enforcement state and name prefix together', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    choose(fixture, 'Enforcement', 'enabled');
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [RELEASED] });
    await settled(fixture);
    choose(fixture, 'Name starts with', 'released/');

    const narrowed = server.expectOne((request) => request.url === LIST.href);
    expect(narrowed.request.params.get('enforcement')).toBe('enabled');
    expect(narrowed.request.params.get('prefix')).toBe('released/');
    narrowed.flush({ repositories: [RELEASED] }, OK);
  });

  it('says so when no repository matches the filters', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({ repositories: [] });

    expect(text(fixture)).toContain('No repository matches.');
  });

  it('shows the server refusing a filter, in place', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    choose(fixture, 'Name starts with', 'x');
    server
      .expectOne((request) => request.url === LIST.href)
      .flush(
        { type: 'urn:vauban:problem:invalid-filter', detail: 'No such filter.', status: 400 },
        BAD_REQUEST,
      );
    await settled(fixture);

    expect(text(fixture)).toContain('No such filter.');
  });

  it('says this install serves no repositories when the home leads to none', async () => {
    await served({});

    const fixture = TestBed.createComponent(Repositories);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('This install serves no repositories.');
  });

  it('says the repositories cannot be read for now when the home cannot be read', async () => {
    await served({ repositories: LIST });
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Repositories);
    fixture.detectChanges();
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      text(fixture).includes('This install serves no repositories.'),
    ]).toEqual(['The repositories are unavailable for now. Try again in a moment.', false]);
  });
});
