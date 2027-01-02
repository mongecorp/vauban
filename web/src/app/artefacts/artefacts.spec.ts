import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { Session } from '@core/session/session';
import { ApiHome } from '@core/api-home/api-home';
import { Artefacts } from './artefacts';
import { AvailableArtefacts, NO_FILTERS } from './available-artefacts';
import { pressWhileBusy } from '@shared/sending.testing';

const ARTEFACTS = { method: 'GET', href: '/api/artefacts' };
const GETTING_STARTED = { method: 'GET', href: '/api/getting-started' };
const NEXT = { method: 'GET', href: '/api/artefacts?after=eyJh' };

const OK = { status: 200, statusText: 'OK' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

const DIGEST = `sha256:${'4f2a9c0e'.repeat(8)}`;

const RELEASED = {
  digest: DIGEST,
  ecosystem: 'oci',
  isReleased: true,
  links: { self: { method: 'GET', href: `/api/artefacts/${DIGEST}` } },
  mediaType: 'application/vnd.oci.image.manifest.v1+json',
  pushedAt: '2026-12-01T09:00:00Z',
  repository: 'released/app',
  tags: ['1.4.2', 'stable'],
  verdict: 'compliant',
};

const PENDING = {
  ...RELEASED,
  digest: `sha256:${'b1d6'.repeat(16)}`,
  isReleased: false,
  repository: 'team/app',
  tags: [],
  verdict: 'pending',
};

/** An npm version, its dist-tag where an image's tags are. */
const NPM = {
  ...RELEASED,
  digest: `sha256:${'e5b2'.repeat(16)}`,
  ecosystem: 'npm',
  mediaType: 'application/vnd.vauban.npm.tarball+gzip',
  package: { name: '@acme/ui', version: '2.3.1' },
  repository: 'npm-released',
  tags: ['latest'],
};

/** A Maven release, by its main jar: it carries no tag. */
const MAVEN = {
  ...RELEASED,
  digest: `sha256:${'a17c'.repeat(16)}`,
  ecosystem: 'maven',
  mediaType: 'application/java-archive',
  package: { name: 'com.acme:billing-core', version: '2.4.0' },
  repository: 'maven-releases',
  tags: [],
};

function page(overrides: object = {}) {
  return { artefacts: [RELEASED], next: null, ...overrides };
}

describe('Artefacts', () => {
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function opened(answer: object = page(), home: object = { artefacts: ARTEFACTS }) {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: home }, OK);
    await settled(fixture);
    if ('artefacts' in home) {
      server.expectOne({ method: 'GET', url: ARTEFACTS.href }).flush(answer, OK);
      await settled(fixture);
    }
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Artefacts>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Artefacts>) {
    return (fixture.nativeElement as HTMLElement).textContent?.replace(/\s+/g, ' ') ?? '';
  }

  function rows() {
    return Array.from(document.querySelectorAll('tbody tr')).map(
      (row) => row.textContent?.replace(/\s+/g, ' ').trim() ?? '',
    );
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.textContent?.trim() === name,
    );
  }

  function field(label: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return document.getElementById(labelled!.htmlFor) as HTMLInputElement & HTMLSelectElement;
  }

  function type(label: string, value: string) {
    const typed = field(label);
    typed.value = value;
    typed.dispatchEvent(new Event('input'));
    typed.dispatchEvent(new Event('change'));
  }

  async function filtered(fixture: ComponentFixture<Artefacts>) {
    control('Filter')!.click();
    await settled(fixture);
  }

  it('lists each artefact through the link the home offers, by repository, tags and digest', async () => {
    await opened();

    expect(rows()).toEqual([
      expect.stringMatching(
        /released\/app.*1\.4\.2.*stable.*sha256:4f2a9c0e4f2a.*2026-12-01 09:00 UTC/,
      ),
    ]);
  });

  it('names an npm version by package and version, with its dist-tags and the repository holding it', async () => {
    await opened(page({ artefacts: [NPM] }));

    expect([links()[0].textContent?.trim(), rows()[0]]).toEqual([
      '@acme/ui@2.3.1',
      '@acme/ui@2.3.1latestReleased sha256:e5b2e5b2e5b2 · npm package tarball · in npm-releasedPushed 2026-12-01 09:00 UTCCompliant 2026-12-01 09:00 UTC Compliant',
    ]);
  });

  it('names a Maven release by its group, artifact and version, with the repository holding it', async () => {
    await opened(page({ artefacts: [MAVEN] }));

    expect([links()[0].textContent?.trim(), rows()[0]]).toEqual([
      'com.acme:billing-core:2.4.0',
      'com.acme:billing-core:2.4.0Released sha256:a17ca17ca17c · Maven archive · in maven-releasesPushed 2026-12-01 09:00 UTCCompliant 2026-12-01 09:00 UTC Compliant',
    ]);
  });

  it('says each verdict in words, and an artefact not yet judged is pending', async () => {
    await opened(page({ artefacts: [RELEASED, PENDING] }));

    expect(rows()[0]).toContain('Compliant');
    expect(rows()[1]).toContain('Pending');
  });

  it('says an unevaluable artefact is served without a policy check, never as compliant', async () => {
    await opened(page({ artefacts: [{ ...RELEASED, verdict: 'unevaluable' }] }));

    expect(rows()[0]).toContain('Not evaluated — served without a policy check');
    expect(rows()[0]).not.toContain('Compliant');
  });

  it('says an index is judged image by image, never that it was served without a policy check', async () => {
    await opened(page({ artefacts: [{ ...RELEASED, verdict: 'judged-by-image' }] }));

    expect(rows()[0]).toContain('Judged image by image');
    expect(rows()[0]).not.toContain('Not evaluated');
  });

  it('says there is nothing to judge in a Maven release that holds only a pom, never that it is compliant', async () => {
    await opened(page({ artefacts: [{ ...MAVEN, verdict: 'nothing-to-judge' }] }));

    expect(rows()[0]).toContain('Nothing to judge — it holds only a pom');
    expect(rows()[0]).not.toContain('Compliant');
  });

  function links() {
    return Array.from(document.querySelectorAll<HTMLAnchorElement>('tbody a'));
  }

  it('opens each artefact on its own page, by its digest', async () => {
    await opened(page({ artefacts: [RELEASED, PENDING] }));

    expect(links().map((link) => link.getAttribute('href'))).toEqual([
      `/artefacts/${RELEASED.digest}`,
      `/artefacts/${PENDING.digest}`,
    ]);
  });

  it('names each artefact link by the words it shows, then its tags and its digest', async () => {
    await opened(page({ artefacts: [RELEASED, PENDING] }));

    expect(links().map((link) => link.getAttribute('aria-label'))).toEqual([
      'released/app, tagged 1.4.2 and stable, sha256:4f2a9c0e4f2a',
      'team/app, sha256:b1d6b1d6b1d6',
    ]);
  });

  it('names an artefact link with one tag by that tag alone', async () => {
    await opened(page({ artefacts: [{ ...RELEASED, tags: ['stable'] }] }));

    expect(links()[0].getAttribute('aria-label')).toBe(
      'released/app, tagged stable, sha256:4f2a9c0e4f2a',
    );
  });

  it('tells two artefacts of one repository with the same tags apart by their links alone', async () => {
    const twin = { ...RELEASED, digest: `sha256:${'c0de'.repeat(16)}` };
    await opened(page({ artefacts: [RELEASED, twin] }));

    const [one, other] = links().map((link) => link.getAttribute('aria-label'));

    expect(one).not.toEqual(other);
  });

  it('moves between artefacts with the arrow keys', async () => {
    await opened(page({ artefacts: [RELEASED, PENDING] }));
    links()[0].focus();

    links()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    const down = document.activeElement;
    links()[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true }));

    expect([down, document.activeElement]).toEqual([links()[1], links()[0]]);
  });

  it('shows an artefact of an ecosystem this page has no name for, as the server names it', async () => {
    const conda = { ...RELEASED, ecosystem: 'conda', mediaType: 'application/vnd.conda.package' };
    await opened(page({ artefacts: [conda] }));

    expect(rows()[0]).toContain('· conda');
  });

  it('says an image is an OCI manifest, and a multi-arch image an OCI index', async () => {
    const index = { ...PENDING, mediaType: 'application/vnd.oci.image.index.v1+json' };
    await opened(page({ artefacts: [RELEASED, index] }));

    expect([rows()[0], rows()[1]]).toEqual([
      expect.stringContaining('sha256:4f2a9c0e4f2a · OCI manifest'),
      expect.stringContaining('sha256:b1d6b1d6b1d6 · OCI index'),
    ]);
  });

  it('says an image of Docker’s own type as it says one of OCI’s, an OCI manifest or index', async () => {
    const manifest = {
      ...RELEASED,
      mediaType: 'application/vnd.docker.distribution.manifest.v2+json',
    };
    const list = {
      ...PENDING,
      mediaType: 'application/vnd.docker.distribution.manifest.list.v2+json',
    };
    await opened(page({ artefacts: [manifest, list] }));

    expect([rows()[0], rows()[1]]).toEqual([
      expect.stringContaining('sha256:4f2a9c0e4f2a · OCI manifest'),
      expect.stringContaining('sha256:b1d6b1d6b1d6 · OCI index'),
    ]);
  });

  it('says a Maven release that holds only a pom is a Maven pom', async () => {
    await opened(
      page({ artefacts: [{ ...MAVEN, mediaType: 'application/vnd.vauban.maven.pom+xml' }] }),
    );

    expect(rows()[0]).toContain('· Maven pom · in maven-releases');
  });

  it('marks an artefact held by an immutable repository as released', async () => {
    await opened(page({ artefacts: [RELEASED, PENDING] }));

    expect(rows()[0]).toContain('Released');
    expect(rows()[1]).not.toContain('Released');
  });

  /** Release notes pushed as a referrer of team/app:1.0, judged on their own. */
  const NOTES = {
    ...PENDING,
    digest: `sha256:${'d07e'.repeat(16)}`,
    referred: {
      artifactType: 'application/vnd.example.release-notes',
      subject: {
        digest: PENDING.digest,
        links: { self: { method: 'GET', href: `/api/artefacts/${PENDING.digest}` } },
        tags: ['1.0'],
      },
    },
  };

  function referred() {
    return document.querySelector<HTMLElement>('tbody tr p');
  }

  it('says what a listed referrer refers to, by its subject and tag, and the type it states', async () => {
    await opened(page({ artefacts: [NOTES] }));

    expect(referred()?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      'Refers to team/app:1.0, as application/vnd.example.release-notes',
    );
  });

  it('opens the subject of a listed referrer on its own page', async () => {
    await opened(page({ artefacts: [NOTES] }));

    expect(referred()?.querySelector('a')?.getAttribute('href')).toBe(
      `/artefacts/${PENDING.digest}`,
    );
  });

  it('names an untagged subject by its repository and digest', async () => {
    const untagged = { ...NOTES.referred, subject: { ...NOTES.referred.subject, tags: [] } };
    await opened(page({ artefacts: [{ ...NOTES, referred: untagged }] }));

    expect(referred()?.textContent).toContain('Refers to team/app, sha256:b1d6b1d6b1d6,');
  });

  it('names a subject its repository no longer holds without a way to it', async () => {
    const gone = { ...NOTES.referred, subject: { ...NOTES.referred.subject, links: null } };
    await opened(page({ artefacts: [{ ...NOTES, referred: gone }] }));

    expect([referred()?.textContent, referred()?.querySelector('a')]).toEqual([
      expect.stringContaining('Refers to team/app:1.0'),
      null,
    ]);
  });

  it('says only what a referrer that states no type refers to', async () => {
    const typeless = { ...NOTES.referred, artifactType: null };
    await opened(page({ artefacts: [{ ...NOTES, referred: typeless }] }));

    expect(referred()?.textContent?.replace(/\s+/g, ' ').trim()).toBe('Refers to team/app:1.0');
  });

  it('says nothing of a subject for an artefact that refers to none', async () => {
    await opened(page({ artefacts: [PENDING] }));

    expect(referred()).toBeNull();
  });

  it('moves between artefacts with the arrow keys, past the subject a referrer names', async () => {
    await opened(page({ artefacts: [NOTES, RELEASED] }));
    const [notes, , released] = links();
    notes.focus();

    notes.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));

    expect(document.activeElement).toBe(released);
  });

  it('narrows the list by search, repository, ecosystem and verdict, asking only for those chosen', async () => {
    const fixture = await opened();
    type('Search', 'app');
    type('Verdict', 'pending');
    await filtered(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('q')).toBe('app');
    expect(asked.request.params.get('verdict')).toBe('pending');
    expect(asked.request.params.has('repository')).toBe(false);
    expect(asked.request.params.has('ecosystem')).toBe(false);
    asked.flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain(
      'Showing artefacts matching “app”, pending, newest push first.',
    );
  });

  it('opens narrowed to the search, repository and verdict the address names', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.componentRef.setInput('q', 'app');
    fixture.componentRef.setInput('verdict', 'pending');
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('q')).toBe('app');
    expect(asked.request.params.get('verdict')).toBe('pending');
    expect(asked.request.params.has('repository')).toBe(false);
    asked.flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain(
      'Showing artefacts matching “app”, pending, newest push first.',
    );
    expect((document.getElementById('artefacts-verdict') as HTMLSelectElement | null)?.value).toBe(
      'pending',
    );
  });

  const QUERY_REFUSED = {
    type: 'urn:vauban:problem:artefacts-query-invalid',
    detail:
      'Name a known ecosystem, verdict and composition, `signed=true` alone, and follow a next page as an answer named it.',
    status: 400,
  };

  async function openedAt(address: Record<string, string>, refused: string[]) {
    const fixture = TestBed.createComponent(Artefacts);
    for (const [name, value] of Object.entries(address)) {
      fixture.componentRef.setInput(name, value);
    }
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush({ ...QUERY_REFUSED, filters: refused }, { status: 400, statusText: 'Bad Request' });
    await settled(fixture);
    return fixture;
  }

  it('says in plain words that the address asks for a filter the list does not have, and shows nothing', async () => {
    const fixture = await openedAt({ verdict: 'foo' }, ['verdict']);

    expect(text(fixture)).toContain(
      'This address asks for a filter the list doesn’t have: verdict “foo”.',
    );
    expect(text(fixture)).not.toContain('Showing');
    expect(text(fixture)).not.toContain('signed=true');
  });

  it('names only the refused filter beside one the list has, and clears it alone', async () => {
    const fixture = await openedAt({ ecosystem: 'npm', signed: 'yes' }, ['signed']);
    expect(text(fixture)).toContain(
      'This address asks for a filter the list doesn’t have: signature “yes”.',
    );
    expect(control('Clear ecosystem')).toBeUndefined();

    control('Clear signature')!.click();
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('ecosystem')).toBe('npm');
    expect(asked.request.params.has('signed')).toBe(false);
    asked.flush(page(), OK);
    await settled(fixture);
    expect(text(fixture)).toContain('Showing artefacts from npm, newest push first.');
  });

  it('names every filter the list does not have', async () => {
    await openedAt({ verdict: 'foo', composition: 'whole' }, ['verdict', 'composition']);

    expect(document.body.textContent).toContain(
      'This address asks for filters the list doesn’t have: verdict “foo”, composition “whole”.',
    );
  });

  function said() {
    return document.querySelector('vb-list-statement p')?.textContent?.replace(/\s+/g, ' ').trim();
  }

  it('says the filters the list does not have where a screen reader is already listening', async () => {
    const fixture = await openedAt({ verdict: 'foo', signed: 'yes' }, ['verdict', 'signed']);
    expect(said()).toBe(
      'This address asks for filters the list doesn’t have: verdict “foo”, signature “yes”.',
    );

    control('Clear verdict')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush({ ...QUERY_REFUSED, filters: ['signed'] }, { status: 400, statusText: 'Bad Request' });
    await settled(fixture);

    expect(said()).toBe('This address asks for a filter the list doesn’t have: signature “yes”.');
  });

  it('announces the sentence again after a Clear answered by another refusal', async () => {
    const fixture = await openedAt({ verdict: 'bogus' }, ['verdict']);
    control('Clear verdict')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush({ ...QUERY_REFUSED, filters: ['signed'] }, { status: 400, statusText: 'Bad Request' });
    await settled(fixture);
    const heard = listening();

    const available = fixture.debugElement.injector.get(AvailableArtefacts);
    const filtered = available.filter({ ...NO_FILTERS, q: 'api' });
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await filtered;
    await settled(fixture);

    expect(heard).toEqual(['Showing artefacts matching “api”, newest push first.']);
  });

  it('says what the list shows once on opening the page', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    const heard = listening();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: ARTEFACTS.href }).flush(page(), OK);
    await settled(fixture);

    expect(heard).toEqual(['Showing every artefact you may read, newest push first.']);
  });

  it('moves focus to the next filter to clear while one is still refused', async () => {
    const fixture = await openedAt({ verdict: 'foo', signed: 'yes' }, ['verdict', 'signed']);

    control('Clear verdict')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush({ ...QUERY_REFUSED, filters: ['signed'] }, { status: 400, statusText: 'Bad Request' });
    await settled(fixture);

    expect(document.activeElement).toBe(control('Clear signature'));
  });

  it('moves focus to what the list shows once the last refused filter is cleared', async () => {
    const fixture = await openedAt({ verdict: 'foo' }, ['verdict']);

    control('Clear verdict')!.click();
    await settled(fixture);
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await settled(fixture);

    expect(document.activeElement).toBe(document.querySelector('vb-list-statement p'));
    expect(said()).toBe('Showing every artefact you may read, newest push first.');
  });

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

  it('says the whole list once after the last filter it does not have is cleared', async () => {
    const fixture = await openedAt({ verdict: 'bogus' }, ['verdict']);
    const heard = listening();

    control('Clear verdict')!.click();
    await settled(fixture);
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await settled(fixture);

    expect(heard).toEqual(['Showing every artefact you may read, newest push first.']);
  });

  it('says only that the address asks for a filter the list does not have, on opening it', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.componentRef.setInput('verdict', 'bogus');
    fixture.detectChanges();
    const heard = listening();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    const beforeTheAnswer = said();
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(
        { ...QUERY_REFUSED, filters: ['verdict'] },
        { status: 400, statusText: 'Bad Request' },
      );
    await settled(fixture);

    expect([beforeTheAnswer, heard]).toEqual([
      '',
      ['This address asks for a filter the list doesn’t have: verdict “bogus”.'],
    ]);
  });

  it('shortens a long value the address asks for', async () => {
    const fixture = await openedAt({ verdict: 'x'.repeat(60) }, ['verdict']);

    expect(text(fixture)).toContain(`verdict “${'x'.repeat(31)}…”`);
  });

  it('shows the server’s words for a refusal that names no filter', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(QUERY_REFUSED, { status: 400, statusText: 'Bad Request' });
    await settled(fixture);

    expect(text(fixture)).toContain('follow a next page as an answer named it');
  });

  it('offers each ecosystem in the case it writes its own name', async () => {
    await opened();

    expect(Array.from(field('Ecosystem').options, (option) => option.textContent?.trim())).toEqual([
      'Any',
      'OCI',
      'npm',
      'Maven',
      'Cargo',
    ]);
  });

  it('narrows the list to npm versions, and says so', async () => {
    const fixture = await opened();
    type('Ecosystem', 'npm');
    await filtered(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('ecosystem')).toBe('npm');
    asked.flush(page({ artefacts: [NPM] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain('Showing artefacts from npm, newest push first.');
  });

  it('names npm on the button that clears it', async () => {
    const fixture = await opened();
    type('Ecosystem', 'npm');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);

    expect(control('Clear npm')).toBeDefined();
  });

  it('narrows the list to artefacts with a signature that verifies, and says so', async () => {
    const fixture = await opened();
    type('Signature', 'true');
    await filtered(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('signed')).toBe('true');
    asked.flush(page({ artefacts: [RELEASED] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain(
      'Showing artefacts with a signature that verifies, newest push first.',
    );
  });

  it('names the signature filter on the button that clears it', async () => {
    const fixture = await opened();
    type('Signature', 'true');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);

    expect(control('Clear “with a signature that verifies”')).toBeDefined();
  });

  it('opens narrowed to signed artefacts when the address says so', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.componentRef.setInput('signed', 'true');
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('signed')).toBe('true');
    asked.flush(page({ artefacts: [RELEASED] }), OK);
    await settled(fixture);
    expect(field('Signature').value).toBe('true');
  });

  it('opens narrowed to the ecosystem the address names', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.componentRef.setInput('ecosystem', 'npm');
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('ecosystem')).toBe('npm');
    asked.flush(page({ artefacts: [NPM] }), OK);
    await settled(fixture);
    expect(field('Ecosystem').value).toBe('npm');
  });

  it('keeps the filters in force in the address, and takes out one cleared', async () => {
    const fixture = await opened();
    type('Search', 'ui');
    type('Ecosystem', 'npm');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);
    const narrowed = TestBed.inject(Router).url;

    control('Clear npm')!.click();
    await settled(fixture);
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await settled(fixture);

    expect([narrowed, TestBed.inject(Router).url]).toEqual(['/?q=ui&ecosystem=npm', '/?q=ui']);
  });

  it('opens narrowed to the artefacts of undetermined composition when the address names them', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.componentRef.setInput('composition', 'undetermined');
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('composition')).toBe('undetermined');
    asked.flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain(
      'Showing artefacts of undetermined composition, newest push first.',
    );
  });

  it('keeps a filter chosen while the list was still loading', async () => {
    const homeLoaded = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await homeLoaded;
    const fixture = TestBed.createComponent(Artefacts);
    const available = fixture.debugElement.injector.get(AvailableArtefacts);
    fixture.detectChanges();

    const filtering = available.filter({ ...NO_FILTERS, verdict: 'pending' });
    for (let round = 0; round < 3; round += 1) {
      await new Promise((answered) => setTimeout(answered));
      for (const home of server.match('/api')) {
        home.flush({ affordances: { artefacts: ARTEFACTS } }, OK);
      }
      for (const asked of server.match((request) => request.url === ARTEFACTS.href)) {
        asked.flush(page({ artefacts: [PENDING] }), OK);
      }
    }
    await filtering;
    await settled(fixture);

    expect(available.filters().verdict).toBe('pending');
  });

  it('shows more below the artefacts already shown, through the next page the server named', async () => {
    const fixture = await opened(page({ next: NEXT }));
    control('Show more')!.click();
    await settled(fixture);
    server.expectOne({ method: 'GET', url: NEXT.href }).flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);

    expect(rows()).toHaveLength(2);
    expect(control('Show more')).toBeUndefined();
  });

  it('reads the next page once while it waits, and says so on its button', async () => {
    const fixture = await opened(page({ next: NEXT }));

    control('Show more')!.click();
    await settled(fixture);
    pressWhileBusy(control('Show more'));
    server.expectOne(NEXT.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);
  });

  it('shows only the filtered artefacts when the first read answers after the filter', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    const first = server.expectOne(
      (request) => request.url === ARTEFACTS.href && !request.params.has('verdict'),
    );
    type('Verdict', 'pending');
    await filtered(fixture);

    server
      .expectOne((request) => request.params.get('verdict') === 'pending')
      .flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    first.flush(page(), OK);
    await settled(fixture);

    expect(rows()).toEqual([expect.stringContaining('team/app')]);
  });

  it('says more may follow when a narrowed page holds none yet but names a next', async () => {
    const fixture = await opened();
    type('Verdict', 'non-compliant');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [], next: NEXT }), OK);
    await settled(fixture);

    expect(text(fixture)).toContain('None found in what was read so far; more may follow.');
    expect(control('Show more')).toBeDefined();
  });

  it('says no artefact matches when the filters select none and nothing follows', async () => {
    const fixture = await opened();
    type('Search', 'nothing-like-it');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);

    expect(text(fixture)).toContain('No artefact matches these filters.');
  });

  it('offers to clear each filter in force on its own when none matches', async () => {
    const fixture = await opened();
    type('Search', 'api');
    type('Repository', 'released/app');
    type('Verdict', 'non-compliant');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);

    expect(control('Clear “api”')).toBeDefined();
    expect(control('Clear released/app')).toBeDefined();
    expect(control('Clear non-compliant')).toBeDefined();
  });

  it('clears one filter alone, asking again under the others', async () => {
    const fixture = await opened();
    type('Search', 'api');
    type('Repository', 'released/app');
    await filtered(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [] }), OK);
    await settled(fixture);

    control('Clear released/app')!.click();
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('q')).toBe('api');
    expect(asked.request.params.has('repository')).toBe(false);
    asked.flush(page(), OK);
    await settled(fixture);
    expect(field('Repository').value).toBe('');
    expect(field('Search').value).toBe('api');
  });

  async function narrowedToNonCompliant(fixture: ComponentFixture<Artefacts>, answer: object) {
    type('Search', 'api');
    type('Verdict', 'non-compliant');
    await filtered(fixture);
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(answer, OK);
    await settled(fixture);
  }

  function leftOut() {
    return document
      .querySelector('[aria-label="Artefacts left out"]')
      ?.textContent?.replace(/\s+/g, ' ')
      .trim();
  }

  it('says how many artefacts not judged yet a narrowed page leaves out, and how to see them', async () => {
    const fixture = await opened();

    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));

    expect(leftOut()).toBe(
      '3 artefacts not judged yet are left out of this page. Narrow to Pending to see them.',
    );
  });

  it('says it of one artefact not judged yet in the singular', async () => {
    const fixture = await opened();

    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 1 }));

    expect(leftOut()).toBe(
      '1 artefact not judged yet is left out of this page. Narrow to Pending to see it.',
    );
  });

  it('counts the artefacts not judged yet left out of every page shown', async () => {
    const fixture = await opened();
    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 2, next: NEXT }));

    control('Show more')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: NEXT.href })
      .flush(page({ artefacts: [PENDING], pendingLeftOut: 1 }), OK);
    await settled(fixture);

    expect(leftOut()).toContain('3 artefacts not judged yet are left out of this page.');
  });

  it('narrows to Pending, keeping the other filters, to show those left out', async () => {
    const fixture = await opened();
    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));

    control('Narrow to Pending')!.click();
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === ARTEFACTS.href);
    expect(asked.request.params.get('verdict')).toBe('pending');
    expect(asked.request.params.get('q')).toBe('api');
    asked.flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    expect(field('Verdict').value).toBe('pending');
    expect(leftOut()).toBe('');
  });

  it('says what the list shows once after Narrow to Pending', async () => {
    const fixture = await opened();
    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));
    const heard = listening();

    control('Narrow to Pending')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);

    expect(heard).toEqual(['Showing artefacts matching “api”, pending, newest push first.']);
  });

  it('still says what the list shows when it changes another way while focus stays on it', async () => {
    const fixture = await opened();
    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));
    control('Narrow to Pending')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);
    await new Promise((later) => setTimeout(later));
    const heard = listening();

    const available = fixture.debugElement.injector.get(AvailableArtefacts);
    const filtered = available.filter({ ...NO_FILTERS, q: 'api' });
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await filtered;
    await settled(fixture);

    expect([heard, document.activeElement]).toEqual([
      ['Showing artefacts matching “api”, newest push first.'],
      document.querySelector('vb-list-statement p'),
    ]);
  });

  it('moves focus to what the list shows once narrowed to Pending', async () => {
    const fixture = await opened();
    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));

    control('Narrow to Pending')!.click();
    await settled(fixture);
    server
      .expectOne((request) => request.url === ARTEFACTS.href)
      .flush(page({ artefacts: [PENDING] }), OK);
    await settled(fixture);

    const statement = document.querySelector('vb-list-statement p');
    expect(document.activeElement).toBe(statement);
    expect(statement?.textContent).toContain('Showing artefacts matching “api”, pending');
  });

  it('says nothing of artefacts left out when the page leaves none out', async () => {
    const fixture = await opened();

    await narrowedToNonCompliant(fixture, page());

    expect(leftOut()).toBe('');
    expect(control('Narrow to Pending')).toBeUndefined();
  });

  it('says the artefacts left out where a screen reader was already listening', async () => {
    const fixture = await opened();
    const listening = document.querySelector('[aria-label="Artefacts left out"]');
    expect(listening?.getAttribute('role')).toBe('status');

    await narrowedToNonCompliant(fixture, page({ pendingLeftOut: 3 }));

    expect(listening?.isConnected).toBe(true);
    expect(listening?.textContent).toContain('3 artefacts not judged yet');
  });

  it('says under a row’s verdict how many of its components were not compared', async () => {
    await opened(page({ artefacts: [{ ...RELEASED, uncompared: 61 }] }));

    expect(rows()[0]).toContain('Compliant61 not compared');
  });

  it('says under a row’s verdict that one of its components was not compared', async () => {
    await opened(page({ artefacts: [{ ...RELEASED, uncompared: 1 }] }));

    expect(rows()[0]).toContain('Compliant1 not compared');
  });

  it('says nothing more under a row’s verdict when every component was compared', async () => {
    await opened(page({ artefacts: [RELEASED] }));

    expect(rows()[0]).not.toContain('not compared');
  });

  it('offers the verdicts in the words the rows use', async () => {
    await opened();

    expect(Array.from(field('Verdict').options, (option) => option.textContent?.trim())).toEqual([
      'Any',
      'Compliant',
      'Non-compliant',
      'Not evaluated — served without a policy check',
      'Pending',
      'Judged image by image',
      'Attached to an image',
    ]);
  });

  it('says the list is narrowed to what is attached to an image', async () => {
    const fixture = await opened();
    const available = fixture.debugElement.injector.get(AvailableArtefacts);
    const filtered = available.filter({ ...NO_FILTERS, verdict: 'attached' });
    server.expectOne((request) => request.url === ARTEFACTS.href).flush(page(), OK);
    await filtered;

    expect(available.statement()).toBe(
      'Showing artefacts attached to an image, newest push first.',
    );
  });

  it("keeps a verdict's icon on its first line while its words wrap beside it", async () => {
    await opened();

    const icon = document.querySelector('tbody td:last-child ng-icon');
    expect(icon?.parentElement?.classList).toContain('items-start');
    expect(icon?.classList).toContain('shrink-0');
  });

  it('names docker login and docker push, to the registry Get started names, when nothing is pushed', async () => {
    const fixture = await opened(page({ artefacts: [] }), {
      artefacts: ARTEFACTS,
      gettingStarted: GETTING_STARTED,
    });
    server
      .expectOne({ method: 'GET', url: GETTING_STARTED.href })
      .flush({ registry: 'vauban.example', steps: {} }, OK);
    await settled(fixture);

    expect(text(fixture)).toContain('docker login vauban.example');
    expect(text(fixture)).toContain('docker push vauban.example/<repository>:<tag>');
  });

  async function signedIn(affordances: object) {
    const loading = TestBed.inject(Session).load();
    server
      .expectOne('/api/session')
      .flush(
        { principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' }, affordances },
        OK,
      );
    await loading;
  }

  it('points to Get set up when nothing is pushed and the session offers tokens', async () => {
    await signedIn({ tokens: { method: 'GET', href: '/api/tokens' } });
    const fixture = await opened(page({ artefacts: [] }));

    const pointer = Array.from(document.querySelectorAll('main a, a')).find((link) =>
      link.textContent?.includes('Get set up'),
    );
    expect(text(fixture)).toContain(
      'Get set up shows how to point Docker, npm and Maven at Vauban.',
    );
    expect(pointer?.getAttribute('href')).toBe('/settings/tokens');
  });

  it('points nowhere when nothing is pushed and the session offers no tokens', async () => {
    await signedIn({});
    const fixture = await opened(page({ artefacts: [] }));

    expect(text(fixture)).not.toContain('Get set up');
  });

  it('invites no push when Get started is not offered', async () => {
    const fixture = await opened(page({ artefacts: [] }));

    expect(text(fixture)).toContain('Nothing you may read has been pushed yet.');
    expect(text(fixture)).not.toContain('docker');
  });

  it('shows the server’s refusal in place', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: ARTEFACTS.href }).flush(
      {
        type: 'about:blank',
        detail: 'Artefacts cannot be read for now.',
        status: 403,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'Artefacts cannot be read for now.',
    );
  });

  it('says the install serves no artefacts when the home offers none', async () => {
    const fixture = await opened(page(), {});

    expect(text(fixture)).toContain('This install serves no artefacts.');
  });

  it('lists the artefacts through the home already read, reading it no more', async () => {
    const homeLoaded = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { artefacts: ARTEFACTS } }, OK);
    await homeLoaded;
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    await settled(fixture);

    server.expectNone('/api');
    server.expectOne({ method: 'GET', url: ARTEFACTS.href }).flush(page(), OK);
    await settled(fixture);
    expect(rows()).toEqual([expect.stringContaining('released/app')]);
  });

  it('reads the home again when it could not be read before, and lists the artefacts', async () => {
    const homeLoaded = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await homeLoaded;

    await opened();

    expect(rows()).toEqual([expect.stringContaining('released/app')]);
  });

  it('says the artefacts cannot be read for now when the home cannot be read', async () => {
    const fixture = TestBed.createComponent(Artefacts);
    fixture.detectChanges();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      text(fixture).includes('This install serves no artefacts.'),
    ]).toEqual(['Artefacts cannot be read for now. Try again in a moment.', false]);
  });

  it('focuses the search when / is pressed outside a field', async () => {
    await opened();
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '/', bubbles: true }));

    expect(document.activeElement).toBe(field('Search'));
  });
});
