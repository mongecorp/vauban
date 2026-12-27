import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Provider } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { FrameState } from '../shell/frame-state';
import { GetStarted } from './get-started';

const GETTING_STARTED = { method: 'GET', href: '/api/getting-started' };
const TOKENS = { method: 'GET', href: '/api/tokens' };

const FRESH = {
  steps: {
    isRepositoryCreated: false,
    isArtefactPushed: false,
    isCompositionReviewed: false,
    isPolicySet: false,
    isEnforcementTurnedOn: false,
  },
  registry: 'vauban.example',
  outbox: { ageSeconds: 30, thresholdSeconds: 900, isBreaching: false },
};

const DELIVERY_BACKED_UP = {
  ...FRESH,
  outbox: { ageSeconds: 1500, thresholdSeconds: 900, isBreaching: true },
};

const PART_WAY = {
  ...FRESH,
  steps: { ...FRESH.steps, isRepositoryCreated: true, isArtefactPushed: true },
};

const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

describe('GetStarted', () => {
  let server: HttpTestingController;

  async function served(
    affordances: object,
    sessionAffordances: object = { tokens: TOKENS },
    providers: Provider[] = [],
  ) {
    TestBed.configureTestingModule({
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting(), ...providers],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
    const signingIn = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush({
      principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
      affordances: sessionAffordances,
    });
    await signingIn;
  }

  afterEach(() => server.verify());

  async function opened(answer: object | null = FRESH, refusal?: object) {
    const fixture = TestBed.createComponent(GetStarted);
    fixture.detectChanges();
    if (refusal) {
      server.expectOne(GETTING_STARTED.href).flush(answer, refusal);
    } else if (answer) {
      server.expectOne(GETTING_STARTED.href).flush(answer);
    }
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture;
  }

  function text(fixture: ComponentFixture<GetStarted>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function step(fixture: ComponentFixture<GetStarted>, title: string) {
    const element = fixture.nativeElement as HTMLElement;
    const found = Array.from(element.querySelectorAll('li')).find((item) =>
      item.querySelector('h2')?.textContent?.includes(title),
    );
    return (found?.textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  function heading(fixture: ComponentFixture<GetStarted>, title: string) {
    const element = fixture.nativeElement as HTMLElement;
    const found = Array.from(element.querySelectorAll('h2')).find((item) =>
      item.textContent?.includes(title),
    );
    return (found?.textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  function key(fixture: ComponentFixture<GetStarted>, title: string) {
    const element = fixture.nativeElement as HTMLElement;
    const found = Array.from(element.querySelectorAll('li')).find((item) =>
      item.querySelector('h2')?.textContent?.includes(title),
    );
    return found?.querySelector('[aria-hidden]')?.textContent?.trim();
  }

  function sides(fixture: ComponentFixture<GetStarted>) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('.one-side img'), (side) =>
      side.getAttribute('src')?.includes('works-wall') ? 'built' : 'staked out',
    );
  }

  function alert(fixture: ComponentFixture<GetStarted>) {
    const element = fixture.nativeElement as HTMLElement;
    return (element.querySelector('[role="alert"]')?.textContent ?? '').replace(/\s+/g, ' ');
  }

  function link(fixture: ComponentFixture<GetStarted>, name: string) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('a'))
      .find((anchor) => anchor.textContent?.trim() === name)
      ?.getAttribute('href');
  }

  it('says how far Get started has come', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(PART_WAY);

    expect(text(fixture)).toContain('2 of 5');
  });

  it('marks each step done in words', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(PART_WAY);

    expect(step(fixture, 'Create a repository')).toContain('Done');
    expect(step(fixture, 'Review its composition')).not.toContain('Done');
  });

  it('numbers the steps, and ticks in place of the number of a done one', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(PART_WAY);

    expect(key(fixture, 'Create a repository')).toBe('');
    expect(key(fixture, 'Review its composition')).toBe('3');
    expect(heading(fixture, 'Create a repository')).toBe('1 · Create a repository');
    expect(heading(fixture, 'Review its composition')).toBe('3 · Review its composition');
  });

  it('draws a side of the wall for each step, built once the step is done', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(PART_WAY);

    expect(sides(fixture)).toEqual(['built', 'built', 'staked out', 'staked out', 'staked out']);
  });

  it('shows the steps’ shape while they are read', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = TestBed.createComponent(GetStarted);
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).querySelectorAll('hlm-skeleton')).toHaveLength(5);
    server.expectOne(GETTING_STARTED.href).flush(FRESH);
  });

  it('collapses a done step to its heading and the word done', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(PART_WAY);

    expect(step(fixture, 'Create a repository')).toBe('1 · Create a repository Done');
  });

  it('says composition is behind while event delivery is past its threshold', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(DELIVERY_BACKED_UP);

    expect(step(fixture, 'Review its composition')).toContain(
      'Composition is behind: the outbox is 25 min behind, past its 15 min threshold. This step ticks once delivery catches up.',
    );
  });

  it('says nothing of delivery while it keeps up', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Review its composition')).not.toContain('behind');
  });

  it('names a declaration that grants the read a push checks its layers with', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Create a repository')).toContain('registry.repositories');
    expect(step(fixture, 'Create a repository')).toContain('released;read=alex;write=alex');
  });

  it('names a declaration that lets the operator turn on enforcement from the repository’s page', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Create a repository')).toContain(
      'released;read=alex;write=alex;set-policy=alex',
    );
  });

  it('names the login and a push to the declared repository itself', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Push an artefact')).toContain('docker login vauban.example -u alex');
    expect(step(fixture, 'Push an artefact')).toContain(
      'docker push vauban.example/released:<tag>',
    );
  });

  it('leads to getting a token, as the session offers tokens', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(link(fixture, 'Get set up')).toBe('/supply/settings/tokens');
  });

  it('offers no token to get when the session offers none', async () => {
    await served({ gettingStarted: GETTING_STARTED }, {});

    const fixture = await opened();

    expect(link(fixture, 'Get set up')).toBeUndefined();
  });

  it('leads to the artefacts to review a composition', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(link(fixture, 'Artefacts')).toBe('/supply/artefacts');
  });

  it('leads to the policies, to preview what a rule would block before it is saved', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Preview what policy blocks')).toContain('before you save it');
    expect(link(fixture, 'Policies')).toBe('/supply/policies');
  });

  it('says the rules a fresh install starts with refuse no artefact for its vulnerabilities', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Preview what policy blocks')).toContain(
      'The rules Vauban starts with refuse no artefact for its vulnerabilities',
    );
  });

  it('leads to the repositories, to turn on enforcement once its impact is shown', async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened();

    expect(step(fixture, 'Turn on enforcement')).toContain('the enforce rule');
    expect(link(fixture, 'Repositories')).toBe('/supply/repositories');
  });

  it("shows a refused read in the server's words, with its problem type to copy", async () => {
    await served({ gettingStarted: GETTING_STARTED });

    const fixture = await opened(
      {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
      FORBIDDEN,
    );

    expect(alert(fixture)).toContain('Only an install administrator may do this.');
    expect(alert(fixture)).toContain('urn:vauban:problem:not-install-administrator');
    expect(text(fixture)).not.toContain('There is nothing for you to set up.');
  });

  it('says there is nothing to set up when the home offers no Get started', async () => {
    await served({});

    const fixture = await opened(null);

    expect(text(fixture)).toContain('There is nothing for you to set up.');
  });

  it('tells the frame beside it the progress it read, so the rail says the same', async () => {
    const frame = { followGettingStarted: vi.fn() };
    await served({ gettingStarted: GETTING_STARTED }, { tokens: TOKENS }, [
      { provide: FrameState, useValue: frame },
    ]);

    await opened(PART_WAY);

    expect(frame.followGettingStarted).toHaveBeenCalledWith({ done: 2, of: 5 });
  });

  it('says get started cannot be read for now when the home cannot be read', async () => {
    await served({ gettingStarted: GETTING_STARTED });
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(GetStarted);
    fixture.detectChanges();
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      ((fixture.nativeElement as HTMLElement).textContent ?? '').includes(
        'There is nothing for you to set up.',
      ),
    ]).toEqual(['Get started is unavailable for now. Try again in a moment.', false]);
  });
});
