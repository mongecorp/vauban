import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Repository } from './repository';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';
import { pressWhileBusy } from '@shared/sending.testing';

const LIST = { method: 'GET', href: '/api/repositories' };
const SELF = { method: 'GET', href: '/api/repositories/released/app' };
const IMPACT = { method: 'GET', href: '/api/repository-enforcement/released/app' };
const ENABLE = { method: 'PUT', href: '/api/repository-enforcement/released/app' };
const ENFORCEABLE = { self: SELF, enforcementImpact: IMPACT, enableEnforcement: ENABLE };
const ADJUST = { method: 'GET', href: '/api/policy' };
const ADJUSTABLE = { ...ENFORCEABLE, adjustPolicy: ADJUST };
const DISABLE = { method: 'DELETE', href: '/api/repository-enforcement/released/app' };
const STOPPABLE = { self: SELF, disableEnforcement: DISABLE };
const INHERITED = { method: 'GET', href: '/api/policy/repositories/released/app' };

function impact(overrides: object = {}) {
  return {
    advisorySet: 42,
    judged: 12,
    refused: 3,
    refusedByRule: [
      { rule: 'no-critical', artefacts: 2 },
      { rule: 'no-kev', artefacts: 1 },
    ],
    servedUnevaluated: 4,
    pulledRecently: 1,
    released: 1,
    neither: 1,
    ...overrides,
  };
}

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
    withheldMembers: 0,
    links: { self: SELF },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

describe('Repository', () => {
  let server: HttpTestingController;

  beforeEach(() => dismissToasts());

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([{ path: 'policies', children: [] }]),
      ],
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
    const terms = Array.from(
      withSigns(fixture.nativeElement as HTMLElement).querySelectorAll('dt'),
    );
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

  it('says a quota under a gibibyte in mebibytes, both numbers in the same unit', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ quota: { limitBytes: 10_485_760, usedBytes: 9_961_472 } }),
    );

    expect(setting(fixture, 'Quota')).toBe(
      '⚠ 9.5 MiB of 10.0 MiB held — pushes are refused at the limit',
    );
  });

  it('says a quota of a few kibibytes in kibibytes', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ quota: { limitBytes: 4_096, usedBytes: 1_024 } }),
    );

    expect(setting(fixture, 'Quota')).toBe('1.0 KiB of 4.0 KiB held');
  });

  it('names the kind and the ecosystem in words', async () => {
    const { fixture } = await opened('released/app', settings());

    expect(setting(fixture, 'Kind')).toBe('Local');
    expect(setting(fixture, 'Ecosystem')).toBe('OCI');
  });

  it('warns that pushes are refused at the limit once nine tenths of the quota is held', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ quota: { limitBytes: 10_737_418_240, usedBytes: 9_663_676_416 } }),
    );

    expect(setting(fixture, 'Quota')).toBe(
      '⚠ 9.0 GiB of 10.0 GiB held — pushes are refused at the limit',
    );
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

  it('says a remote whose upstream answered last is reachable', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({
        kind: 'remote',
        upstream: 'registry-1.docker.io/library',
        upstreamStanding: { kind: 'reachable', since: '2026-12-01T09:00:00Z' },
      }),
    );

    expect(setting(fixture, 'Upstream status')).toBe('Reachable since 2026-12-01 09:00 UTC');
  });

  it('says a remote whose upstream failed last is serving from cache', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({
        kind: 'remote',
        upstream: 'registry-1.docker.io/library',
        upstreamStanding: { kind: 'servingFromCache', since: '2026-12-02T10:30:00Z' },
      }),
    );

    expect(setting(fixture, 'Upstream status')).toBe(
      '⚠ Unreachable — serving from cache since 2026-12-02 10:30 UTC',
    );
  });

  it('says a remote never pulled through has not asked its upstream yet', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({
        kind: 'remote',
        upstream: 'registry-1.docker.io/library',
        upstreamStanding: { kind: 'unasked' },
      }),
    );

    expect(setting(fixture, 'Upstream status')).toBe('Not asked yet');
  });

  it('says which members of a virtual npm repository answer for a package', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', ecosystem: 'npm', resolutionOrder: ['npm-internal', 'npmjs'] }),
    );

    expect(text(fixture)).toContain(
      'Once a local member holds a package, only local members answer for it; a remote member is asked only when no local member holds it, so a public package cannot stand in for an internal one.',
    );
  });

  it('says which members of a virtual Maven repository answer for an artifact', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', ecosystem: 'maven', resolutionOrder: ['team', 'central'] }),
    );

    expect(text(fixture)).toContain(
      'Once a local member holds an artifact, only local members answer for it; a remote member is asked only when no local member holds it, so a public artifact cannot stand in for an internal one. Its maven-metadata.xml lists the versions of every member that answers.',
    );
  });

  it('says nothing of packages on a virtual repository of another ecosystem', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', ecosystem: 'oci', resolutionOrder: ['released/app'] }),
    );

    expect(text(fixture)).not.toContain('Once a local member holds a package');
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

  it('says how many members of a virtual repository are left unnamed, after those named', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: ['docker-hub'], withheldMembers: 2 }),
    );

    expect(text(fixture)).toContain('2 more members are not named: you may not read them.');
  });

  it('says so of a single member left unnamed', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: ['docker-hub'], withheldMembers: 1 }),
    );

    expect(text(fixture)).toContain('1 more member is not named: you may not read it.');
  });

  it('shows no resolution order when no member is named, only how many are left unnamed', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: [], withheldMembers: 2 }),
    );

    expect((fixture.nativeElement as HTMLElement).querySelector('ol')).toBeNull();
    expect(text(fixture)).toContain('2 members are not named: you may not read them.');
    expect(text(fixture)).not.toContain('more');
  });

  it('says so of a single member left unnamed when no member is named', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: [], withheldMembers: 1 }),
    );

    expect(text(fixture)).toContain('1 member is not named: you may not read it.');
  });

  it('says nothing of unnamed members when every member is named', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ kind: 'virtual', resolutionOrder: ['docker-hub'], withheldMembers: 0 }),
    );

    expect(text(fixture)).not.toContain('not named');
  });

  it('lists the policy rules the repository inherits, as the server answers them', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ links: { self: SELF, inheritedRules: INHERITED } }),
    );
    server.expectOne({ method: 'GET', url: INHERITED.href }).flush(
      {
        rules: [
          {
            id: 'worst-findings',
            kind: 'severity_threshold',
            parameters: [{ name: 'minimum', value: 'critical' }],
            author: 'bob',
            modifiedAt: '2026-12-01T09:00:00Z',
            disabledFor: [],
          },
        ],
      },
      OK,
    );
    await settled(fixture);

    const inherited = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll(
        '[aria-labelledby="inherited-rules"] li',
      ),
    ).map((rule) => rule.textContent?.replace(/\s+/g, ' ').trim());
    expect(inherited).toEqual(['worst-findings — severity_threshold, minimum: critical']);
  });

  it('says a repository that inherits no rule serves every artefact', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ links: { self: SELF, inheritedRules: INHERITED } }),
    );
    server.expectOne({ method: 'GET', url: INHERITED.href }).flush({ rules: [] }, OK);
    await settled(fixture);

    expect(text(fixture)).toContain('No policy rule applies: every artefact is served.');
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

  function button(name: string): HTMLButtonElement | undefined {
    return Array.from(document.querySelectorAll('button')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
  }

  function dialog(): string {
    return (document.querySelector('[role="dialog"]')?.textContent ?? '').replace(/\s+/g, ' ');
  }

  async function previewed(answer: object = impact(), links: object = ENFORCEABLE) {
    const { fixture } = await opened(
      'released/app',
      settings({ isEnforcementEnabled: false, links }),
    );
    button('Enforce policy…')?.click();
    server.expectOne({ method: 'GET', url: IMPACT.href }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  it('says over the page why what enforcing would refuse could not be counted', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ isEnforcementEnabled: false, links: ENFORCEABLE }),
    );

    button('Enforce policy…')?.click();
    server
      .expectOne({ method: 'GET', url: IMPACT.href })
      .flush(
        { type: 'about:blank', detail: 'Work is behind.', status: 503 },
        { status: 503, statusText: 'Service Unavailable' },
      );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not count what enforcing policy on released/app would refuse. Work is behind.',
    ]);
  });

  it('offers adjusting the policy beside enforcing it, where the server links it', async () => {
    await previewed(impact(), ADJUSTABLE);

    expect(button('Adjust policy')).toBeDefined();
  });

  it('offers no adjusting of the policy where the server does not link it', async () => {
    await previewed();

    expect(button('Adjust policy')).toBeUndefined();
  });

  it('adjusting the policy leads to the policies, naming the repository previewed', async () => {
    const fixture = await previewed(impact(), ADJUSTABLE);

    button('Adjust policy')?.click();
    await settled(fixture);

    expect(TestBed.inject(Router).url).toBe('/policies?for=released%2Fapp');
  });

  it('previews enforcement again when the policies send the person back to it', async () => {
    const fixture = TestBed.createComponent(Repository);
    fixture.componentRef.setInput('name', 'released/app');
    fixture.componentRef.setInput('preview', 'enforcement');
    fixture.detectChanges();
    server
      .expectOne((request) => request.url === LIST.href)
      .flush({ repositories: [summary('released/app', SELF.href)] }, OK);
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: SELF.href })
      .flush(settings({ isEnforcementEnabled: false, links: ADJUSTABLE }), OK);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: IMPACT.href }).flush(impact(), OK);
    await settled(fixture);

    expect(dialog()).toContain('Enforcing policy would refuse 3 of the 12 artefacts');
  });

  it('says turning enforcement on needs set-policy here when the server says that is what is missing', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ isEnforcementEnabled: false, enforcementSwitchNeeds: 'set-policy' }),
    );

    expect(text(fixture)).toContain(
      'Turning enforcement on needs the set-policy permission on this repository.',
    );
    expect((fixture.nativeElement as HTMLElement).querySelector('dd strong')?.textContent).toBe(
      'set-policy',
    );
  });

  it('says turning enforcement off needs set-policy here while it enforces and that is what is missing', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ isEnforcementEnabled: true, enforcementSwitchNeeds: 'set-policy' }),
    );

    expect(text(fixture)).toContain(
      'Turning enforcement off needs the set-policy permission on this repository.',
    );
  });

  it('says nothing of set-policy when the server names nothing missing', async () => {
    const { fixture } = await opened('released/app', settings({ isEnforcementEnabled: false }));

    expect(text(fixture)).not.toContain('set-policy');
  });

  it('offers enforcing policy only where the server links it', async () => {
    await opened('released/app', settings({ isEnforcementEnabled: false }));

    expect(button('Enforce policy…')).toBeUndefined();
  });

  it('shows what enforcing policy would refuse before it is enabled', async () => {
    await previewed();

    expect(dialog()).toContain(
      'Enforcing policy would refuse 3 of the 12 artefacts released/app holds',
    );
    expect(dialog()).toContain('1 pulled in the last 7 days');
    expect(dialog()).toContain('1 released');
    expect(dialog()).toContain('1 neither pulled lately nor released');
    expect(dialog()).toContain('no-critical: 2');
    expect(dialog()).toContain('no-kev: 1');
  });

  it('shows the artefacts served unevaluated apart from those refused', async () => {
    await previewed();

    expect(dialog()).toContain(
      '4 could not be judged and would still be served, as a pull is when policy cannot judge it',
    );
  });

  it('says how many were pulled lately is unknown when the server could not tell', async () => {
    await previewed(impact({ pulledRecently: undefined }));

    expect(dialog()).toContain('How many were pulled in the last 7 days is unknown');
  });

  it('enforces policy once confirmed, then shows the repository enforcing', async () => {
    const fixture = await previewed();

    button('Enforce policy')?.click();
    server
      .expectOne({ method: 'PUT', url: ENABLE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server.expectOne({ method: 'GET', url: SELF.href }).flush(settings(), OK);
    await settled(fixture);

    expect(setting(fixture, 'Enforcement')).toBe('Enforced');
  });

  it('counts what enforcing would refuse once while it waits, and says so on its button', async () => {
    const { fixture } = await opened(
      'released/app',
      settings({ isEnforcementEnabled: false, links: ENFORCEABLE }),
    );

    button('Enforce policy…')?.click();
    await settled(fixture);
    pressWhileBusy(button('Enforce policy…'));
    server.expectOne({ method: 'GET', url: IMPACT.href }).flush(impact(), OK);
    await settled(fixture);

    expect(button('Enforce policy…')?.hasAttribute('aria-busy')).toBe(false);
  });

  it('enforces policy once while it waits, and says so in the dialog', async () => {
    const fixture = await previewed();

    button('Enforce policy')?.click();
    await settled(fixture);
    pressWhileBusy(button('Enforce policy'));
    server
      .expectOne({ method: 'PUT', url: ENABLE.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button('Enforce policy')?.hasAttribute('aria-busy')).toBe(false);
  });

  it('announces that the repository now enforces policy, and moves focus to stopping it', async () => {
    const fixture = await previewed();

    button('Enforce policy')?.click();
    server
      .expectOne({ method: 'PUT', url: ENABLE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server.expectOne({ method: 'GET', url: SELF.href }).flush(settings({ links: STOPPABLE }), OK);
    await settled(fixture);

    expect([toasted(), document.activeElement?.textContent?.trim()]).toEqual([
      ['success: released/app now enforces policy.'],
      'Stop enforcing…',
    ]);
  });

  it('shows the server refusing to enforce policy, in the dialog', async () => {
    const fixture = await previewed();

    button('Enforce policy')?.click();
    server.expectOne({ method: 'PUT', url: ENABLE.href }).flush(
      {
        type: 'urn:vauban:problem:policy-setting-refused',
        detail: 'You may not set this repository’s policy.',
        status: 403,
      },
      { status: 403, statusText: 'Forbidden' },
    );
    await settled(fixture);

    expect(dialog()).toContain('You may not set this repository’s policy.');
  });

  async function askedToStop() {
    const { fixture } = await opened('released/app', settings({ links: STOPPABLE }));
    button('Stop enforcing…')?.click();
    await settled(fixture);
    return fixture;
  }

  it('offers to stop enforcing policy only where the server links it', async () => {
    await opened('released/app', settings());

    expect(button('Stop enforcing…')).toBeUndefined();
  });

  it('asks before it stops enforcing policy, saying pulls would no longer be refused', async () => {
    await askedToStop();

    expect(dialog()).toContain('Stop enforcing policy on released/app?');
    expect(dialog()).toContain('Pulls from released/app would no longer be refused by policy.');
  });

  it('stops enforcing policy once confirmed, then shows the repository not enforcing', async () => {
    const fixture = await askedToStop();

    button('Stop enforcing')?.click();
    server
      .expectOne({ method: 'DELETE', url: DISABLE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: SELF.href })
      .flush(settings({ isEnforcementEnabled: false }), OK);
    await settled(fixture);

    expect(setting(fixture, 'Enforcement')).toBe('Not enforced');
  });

  it('stops enforcing policy once while it waits, and says so in the dialog', async () => {
    const fixture = await askedToStop();

    button('Stop enforcing')?.click();
    await settled(fixture);
    pressWhileBusy(button('Stop enforcing'));
    server
      .expectOne({ method: 'DELETE', url: DISABLE.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button('Stop enforcing')?.hasAttribute('aria-busy')).toBe(false);
  });

  it('announces that the repository no longer enforces policy, and moves focus to enforcing it', async () => {
    const fixture = await askedToStop();

    button('Stop enforcing')?.click();
    server
      .expectOne({ method: 'DELETE', url: DISABLE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: SELF.href })
      .flush(settings({ isEnforcementEnabled: false, links: ENFORCEABLE }), OK);
    await settled(fixture);

    expect([toasted(), document.activeElement?.textContent?.trim()]).toEqual([
      ['success: released/app no longer enforces policy.'],
      'Enforce policy…',
    ]);
  });

  it('shows the server refusing to stop enforcing policy, in the dialog', async () => {
    const fixture = await askedToStop();

    button('Stop enforcing')?.click();
    server.expectOne({ method: 'DELETE', url: DISABLE.href }).flush(
      {
        type: 'urn:vauban:problem:enforcement-declared',
        detail: 'This repository’s configuration says whether it enforces policy; change it there.',
        status: 409,
      },
      { status: 409, statusText: 'Conflict' },
    );
    await settled(fixture);

    expect(dialog()).toContain('change it there');
  });

  it('says a repository no longer declared is kept read-only until declared again', async () => {
    const { fixture } = await opened('released/app', settings({ isRetired: true }));

    expect((fixture.nativeElement as HTMLElement).textContent).toContain(
      'No longer declared: kept as it was, read-only, until its configuration declares it again.',
    );
  });

  it('says a repository’s configuration sets its enforcement, with no switch to offer', async () => {
    const { fixture } = await opened('released/app', settings({ isEnforcementDeclared: true }));

    expect(setting(fixture, 'Enforcement')).toBe('Enforced, set by configuration');
  });
});
