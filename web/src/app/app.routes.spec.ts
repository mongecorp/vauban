import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Title } from '@angular/platform-browser';
import { provideRouter, Router, TitleStrategy } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { AppTitleStrategy } from '@core/configuration/title-strategy';
import { Session } from '@core/session/session';
import { repositoryName, repositoryTitle, routes } from './app.routes';

@Component({ template: '' })
class AnyRepository {}

/** The application's own routes, once the session has answered with `status`. */
async function openedWith(status: 200 | 401) {
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter(routes),
      { provide: TitleStrategy, useClass: AppTitleStrategy },
    ],
  });
  const loading = TestBed.inject(Session).load();
  TestBed.inject(HttpTestingController)
    .expectOne('/api/session')
    .flush(
      {
        principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
        affordances: {},
      },
      { status, statusText: status === 200 ? 'OK' : 'Unauthorized' },
    );
  await loading;
}

describe('A repository page', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          { matcher: repositoryName, title: repositoryTitle, component: AnyRepository },
        ]),
        { provide: TitleStrategy, useClass: AppTitleStrategy },
      ],
    });
  });

  it('is titled with the repository it shows', async () => {
    const harness = await RouterTestingHarness.create();

    await harness.navigateByUrl('/team/app');

    expect(TestBed.inject(Title).getTitle()).toBe('team/app · Vauban');
  });

  it('is titled with the next repository once moved to it', async () => {
    const harness = await RouterTestingHarness.create();
    await harness.navigateByUrl('/team/app');

    await harness.navigateByUrl('/released/team-a');

    expect(TestBed.inject(Title).getTitle()).toBe('released/team-a · Vauban');
  });
});

describe('The root', () => {
  it('is the overview, in the frame', async () => {
    await openedWith(200);

    await TestBed.inject(Router).navigateByUrl('/');

    expect(TestBed.inject(Title).getTitle()).toBe('Overview · Vauban');
  });

  it('signs in first', async () => {
    await openedWith(401);

    await TestBed.inject(Router).navigateByUrl('/');

    expect(TestBed.inject(Router).url).toBe('/login?return=%2F');
  });
});

describe('An address from before the screens moved to the root', () => {
  it.each([
    ['/supply', '/'],
    ['/supply/denials/dn_0000', '/denials/dn_0000'],
    ['/supply/settings/tokens', '/settings/tokens'],
    ['/supply/repositories/released/team-a', '/repositories/released/team-a'],
    ['/supply/artefacts?q=api&verdict=pending#latest', '/artefacts?q=api&verdict=pending#latest'],
  ])('leads from %s to %s', async (kept, screen) => {
    await openedWith(200);

    await TestBed.inject(Router).navigateByUrl(kept);

    expect(TestBed.inject(Router).url).toBe(screen);
  });

  it('signs in first, then returns to the screen it became', async () => {
    await openedWith(401);

    await TestBed.inject(Router).navigateByUrl('/supply/denials/dn_0000?from=ci');

    expect(TestBed.inject(Router).url).toBe('/login?return=%2Fdenials%2Fdn_0000%3Ffrom%3Dci');
  });
});
