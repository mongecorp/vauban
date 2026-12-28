import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repositories } from './repositories';

const LIST = { method: 'GET', href: '/api/repositories' };

const RELEASED = {
  name: 'released/app',
  kind: 'local',
  ecosystem: 'oci',
  isEnforcementEnabled: true,
  resolutionOrder: [],
  withheldMembers: 0,
  links: { self: { method: 'GET', href: '/api/repositories/released/app' } },
};

const DOCKER_HUB = {
  name: 'docker-hub',
  kind: 'remote',
  ecosystem: 'oci',
  isEnforcementEnabled: false,
  resolutionOrder: [],
  withheldMembers: 0,
  links: { self: { method: 'GET', href: '/api/repositories/docker-hub' } },
};

const NPM_RELEASED = {
  name: 'npm-released',
  kind: 'local',
  ecosystem: 'npm',
  isEnforcementEnabled: false,
  resolutionOrder: [],
  withheldMembers: 0,
  links: { self: { method: 'GET', href: '/api/repositories/npm-released' } },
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

  it('draws the works still to build while no repository is declared', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({ repositories: [] });

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).not.toBeNull();
  });

  it('draws nothing beside the repositories it lists', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).toBeNull();
  });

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

  it('lets a keyboard scroll the table where it is wider than the page', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    const scrolled = (fixture.nativeElement as HTMLElement).querySelector('table')?.parentElement;
    expect([scrolled?.tabIndex, scrolled?.getAttribute('role')]).toEqual([0, 'region']);
    const label = scrolled?.getAttribute('aria-labelledby') ?? '';
    expect(document.getElementById(label)?.textContent?.trim()).toBe('Repositories');
  });

  it('says in words whether each repository enforces its policy', async () => {
    await served({ repositories: LIST });

    const fixture = await opened();

    const rows = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr'),
    ).map((row) =>
      Array.from(row.querySelectorAll('td'), (cell) => withSigns(cell).textContent?.trim()),
    );
    expect(rows).toEqual([
      ['docker-hub', 'Remote', 'OCI', 'Not enforced'],
      ['released/app', 'Local', 'OCI', '✓ Enforced'],
    ]);
  });

  /** What each row says under its repository's name, by that name. */
  function saidUnder(fixture: ComponentFixture<Repositories>) {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr td:first-child'),
      (cell) => [
        cell.querySelector('a')?.textContent?.trim(),
        withSigns(cell).querySelector('p')?.textContent?.trim().replace(/\s+/g, ' '),
      ],
    );
  }

  it('names each remote’s upstream, and whether it answers', async () => {
    await served({ repositories: LIST });
    const remote = (name: string, upstream: string, upstreamStanding: object) => ({
      ...DOCKER_HUB,
      name,
      upstream,
      upstreamStanding,
    });

    const fixture = await opened({
      repositories: [
        remote('central', 'https://repo.maven.apache.org/maven2', { kind: 'unasked' }),
        remote('docker-hub', 'https://registry-1.docker.io', {
          kind: 'reachable',
          since: '2026-12-16T06:00:00Z',
        }),
        remote('npmjs', 'https://registry.npmjs.org', {
          kind: 'servingFromCache',
          since: '2026-12-16T09:41:00Z',
        }),
      ],
    });

    expect(saidUnder(fixture)).toEqual([
      ['central', 'From repo.maven.apache.org/maven2 · Not asked yet'],
      ['docker-hub', 'From registry-1.docker.io · Reachable since 2026-12-16 06:00 UTC'],
      [
        'npmjs',
        'From registry.npmjs.org · ⚠ Unreachable — serving from cache since 2026-12-16 09:41 UTC',
      ],
    ]);
  });

  it('keeps the scheme of an upstream reached without encryption', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({
      repositories: [
        {
          ...DOCKER_HUB,
          upstream: 'http://mirror.internal',
          upstreamStanding: { kind: 'unasked' },
        },
      ],
    });

    expect(saidUnder(fixture)).toEqual([
      ['docker-hub', 'From http://mirror.internal · Not asked yet'],
    ]);
  });

  it('lists the members a virtual repository resolves through, in order', async () => {
    await served({ repositories: LIST });
    const virtual = (name: string, resolutionOrder: string[]) => ({
      ...NPM_RELEASED,
      name,
      kind: 'virtual',
      resolutionOrder,
    });

    const fixture = await opened({
      repositories: [
        virtual('npm', ['npm-internal', 'npm-released', 'npmjs']),
        virtual('npm-one', ['npm-released']),
        virtual('npm-two', ['npm-released', 'npmjs']),
      ],
    });

    expect(saidUnder(fixture)).toEqual([
      ['npm', 'Resolves through npm-internal, npm-released, then npmjs'],
      ['npm-one', 'Resolves through npm-released'],
      ['npm-two', 'Resolves through npm-released, then npmjs'],
    ]);
  });

  it('says apart from the resolution how many members of a virtual repository are left unnamed', async () => {
    await served({ repositories: LIST });
    const virtual = (name: string, resolutionOrder: string[], withheldMembers: number) => ({
      ...NPM_RELEASED,
      name,
      kind: 'virtual',
      resolutionOrder,
      withheldMembers,
    });

    const fixture = await opened({
      repositories: [
        virtual('npm', ['npm-released', 'npmjs'], 1),
        virtual('npm-one', ['npm-released'], 2),
        virtual('npm-none', [], 2),
        virtual('npm-single', [], 1),
      ],
    });

    expect(saidUnder(fixture)).toEqual([
      [
        'npm',
        'Resolves through npm-released, then npmjs. 1 member is not named: you may not read it.',
      ],
      ['npm-one', 'Resolves through npm-released. 2 members are not named: you may not read them.'],
      ['npm-none', '2 members are not named: you may not read them.'],
      ['npm-single', '1 member is not named: you may not read it.'],
    ]);
  });

  it('names no unnamed members when the server says nothing of them', async () => {
    await served({ repositories: LIST });
    const { withheldMembers: _, ...fromAnEarlierServer } = NPM_RELEASED;

    const fixture = await opened({
      repositories: [
        { ...fromAnEarlierServer, name: 'npm', kind: 'virtual', resolutionOrder: ['npmjs'] },
      ],
    });

    expect(saidUnder(fixture)).toEqual([['npm', 'Resolves through npmjs']]);
  });

  it('says nothing under a local repository', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({ repositories: [RELEASED] });

    expect(saidUnder(fixture)).toEqual([['released/app', undefined]]);
  });

  it('shows a repository of an ecosystem this page has no name for, as the server names it', async () => {
    await served({ repositories: LIST });

    const fixture = await opened({ repositories: [{ ...RELEASED, ecosystem: 'conda' }] });

    expect((fixture.nativeElement as HTMLElement).querySelector('tbody tr')?.textContent).toMatch(
      /released\/app.*conda/s,
    );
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
      'Showing repositories whose name starts with “released/”, of kind local, enforced.',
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

  it('offers every ecosystem a repository may hold, each as it writes its own name', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    expect(
      Array.from(field(fixture, 'Ecosystem').options, (option) => option.textContent?.trim()),
    ).toEqual(['Any', 'OCI', 'npm', 'Maven']);
  });

  it('narrows the list to npm repositories, and says so', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();

    choose(fixture, 'Ecosystem', 'npm');

    const narrowed = server.expectOne((request) => request.url === LIST.href);
    expect(narrowed.request.params.get('ecosystem')).toBe('npm');
    narrowed.flush({ repositories: [NPM_RELEASED] }, OK);
    await settled(fixture);
    expect(text(fixture)).toContain('Showing repositories for npm.');
  });

  const ECOSYSTEM_REFUSED = {
    type: 'urn:vauban:problem:repository-filter-invalid',
    detail:
      'Filter by kind local, remote or virtual, ecosystem oci, npm or maven, and enforcement enabled or disabled.',
    status: 400,
    filters: ['ecosystem'],
  };

  /**
   * What a screen reader is told by the list's sentence from now on, in order: what the live region
   * announces while it is live, and what it reads where focus lands on it.
   */
  function listening(): string[] {
    const heard: string[] = [];
    const sentence = document.querySelector<HTMLElement>('vb-list-statement p')!;
    const sentenceSaid = () => sentence.textContent?.replace(/\s+/g, ' ').trim() ?? '';
    new MutationObserver(() => {
      if (sentence.getAttribute('aria-live') === 'polite' && sentenceSaid()) {
        heard.push(sentenceSaid());
      }
    }).observe(sentence, { childList: true, subtree: true, characterData: true });
    sentence.addEventListener('focus', () => heard.push(sentenceSaid()));
    return heard;
  }

  async function openedAtBogusEcosystem() {
    await served({ repositories: LIST });
    const fixture = TestBed.createComponent(Repositories);
    fixture.componentRef.setInput('ecosystem', 'bogus');
    fixture.detectChanges();
    return fixture;
  }

  it('says only that the address asks for a filter the list does not have, on opening it', async () => {
    const fixture = await openedAtBogusEcosystem();
    const heard = listening();
    const beforeTheAnswer = document.querySelector('vb-list-statement p')?.textContent?.trim();

    server.expectOne((request) => request.url === LIST.href).flush(ECOSYSTEM_REFUSED, BAD_REQUEST);
    await settled(fixture);

    expect([beforeTheAnswer, heard]).toEqual([
      '',
      ['This address asks for a filter the list doesn’t have: ecosystem “bogus”.'],
    ]);
  });

  it('says every repository once after Clear ecosystem, with focus on what the list shows', async () => {
    const fixture = await openedAtBogusEcosystem();
    server.expectOne((request) => request.url === LIST.href).flush(ECOSYSTEM_REFUSED, BAD_REQUEST);
    await settled(fixture);
    const heard = listening();

    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'))
      .find((candidate) => candidate.textContent?.trim() === 'Clear ecosystem')!
      .click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [DOCKER_HUB, RELEASED] }, OK);
    await settled(fixture);

    expect([heard, document.activeElement]).toEqual([
      ['Showing every repository you may read.'],
      document.querySelector('vb-list-statement p'),
    ]);
  });

  it('says the address asks for filters the list does not have, names them, and clears one alone', async () => {
    await served({ repositories: LIST });
    const fixture = TestBed.createComponent(Repositories);
    fixture.componentRef.setInput('kind', 'cloud');
    fixture.componentRef.setInput('ecosystem', 'npm');
    fixture.detectChanges();
    server
      .expectOne((request) => request.url === LIST.href)
      .flush(
        {
          type: 'urn:vauban:problem:repository-filter-invalid',
          detail:
            'Filter by kind local, remote or virtual, ecosystem oci, npm or maven, and enforcement enabled or disabled.',
          status: 400,
          filters: ['kind'],
        },
        BAD_REQUEST,
      );
    await settled(fixture);
    expect(text(fixture)).toContain(
      'This address asks for a filter the list doesn’t have: kind “cloud”.',
    );
    expect(text(fixture)).not.toContain('Showing');

    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'))
      .find((candidate) => candidate.textContent?.trim() === 'Clear kind')!
      .click();
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === LIST.href);
    expect(asked.request.params.toString()).toBe('ecosystem=npm');
    asked.flush({ repositories: [NPM_RELEASED] }, OK);
    await settled(fixture);
    expect(text(fixture)).not.toContain('This address asks');
  });

  it('opens narrowed to the filters the address names, each field showing its own', async () => {
    await served({ repositories: LIST });
    const fixture = TestBed.createComponent(Repositories);
    fixture.componentRef.setInput('kind', 'local');
    fixture.componentRef.setInput('ecosystem', 'npm');
    fixture.componentRef.setInput('enforcement', 'disabled');
    fixture.componentRef.setInput('prefix', 'npm-');
    fixture.detectChanges();

    const asked = server.expectOne((request) => request.url === LIST.href);
    asked.flush({ repositories: [NPM_RELEASED] }, OK);
    await settled(fixture);

    expect(asked.request.params.toString()).toBe(
      'kind=local&ecosystem=npm&enforcement=disabled&prefix=npm-',
    );
    expect(
      ['Kind', 'Ecosystem', 'Enforcement', 'Name starts with'].map(
        (label) => field(fixture, label).value,
      ),
    ).toEqual(['local', 'npm', 'disabled', 'npm-']);
  });

  it('keeps the filters in force in the address, and takes out one no longer chosen', async () => {
    await served({ repositories: LIST });
    const fixture = await opened();
    choose(fixture, 'Kind', 'local');
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
    await settled(fixture);
    choose(fixture, 'Ecosystem', 'npm');
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
    await settled(fixture);
    const narrowed = TestBed.inject(Router).url;

    choose(fixture, 'Kind', '');
    server.expectOne((request) => request.url === LIST.href).flush({ repositories: [] }, OK);
    await settled(fixture);

    expect([narrowed, TestBed.inject(Router).url]).toEqual([
      '/?kind=local&ecosystem=npm',
      '/?ecosystem=npm',
    ]);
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
