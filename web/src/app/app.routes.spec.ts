import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Title } from '@angular/platform-browser';
import { provideRouter, TitleStrategy } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { AppTitleStrategy } from '@core/configuration/title-strategy';
import { repositoryName, repositoryTitle } from './app.routes';

@Component({ template: '' })
class AnyRepository {}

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
