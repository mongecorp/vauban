import { Location } from '@angular/common';
import { provideLocationMocks } from '@angular/common/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, RouterLink } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { IN_PLACE, PageFocus } from './page-focus';

@Component({
  imports: [RouterLink],
  template: `<h1>Artefacts</h1>
    <a routerLink="/artefact">An artefact</a>
    <a [routerLink]="[]" [queryParams]="{ tab: 'findings' }">Findings</a>`,
})
class Artefacts {}

@Component({ template: `<h1>An artefact</h1>` })
class Artefact {}

@Component({
  imports: [RouterLink],
  template: `<h1>A repository</h1>
    <a routerLink="/repositories/team-web">Another repository</a>`,
})
class Repository {}

describe('PageFocus', () => {
  let harness: RouterTestingHarness;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideLocationMocks(),
        provideRouter([
          { path: 'artefacts', component: Artefacts },
          { path: 'artefact', component: Artefact },
          { path: 'repositories/:name', component: Repository },
        ]),
      ],
    });
    TestBed.inject(PageFocus).start();
    TestBed.inject(Router).initialNavigation();
    harness = await RouterTestingHarness.create();
    await harness.navigateByUrl('/artefacts');
  });

  function page(): HTMLElement {
    return harness.routeNativeElement as HTMLElement;
  }

  function heading(): HTMLElement | null {
    return page().querySelector('h1');
  }

  async function followed(name: string): Promise<void> {
    const link = Array.from(page().querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === name,
    );
    link!.focus();
    link!.click();
    await harness.fixture.whenStable();
  }

  it('leaves the first page opened to the browser', () => {
    expect(document.activeElement).not.toBe(heading());
  });

  it('moves focus to the heading of the page a link opens', async () => {
    await followed('An artefact');

    expect(document.activeElement).toBe(heading());
  });

  it('names the page it moves to once, by its heading', async () => {
    await followed('An artefact');

    expect([document.activeElement?.tagName, document.activeElement?.textContent?.trim()]).toEqual([
      'H1',
      'An artefact',
    ]);
  });

  async function openedInPlace(url: string): Promise<void> {
    await TestBed.inject(Router).navigateByUrl(url, { replaceUrl: true, info: IN_PLACE });
    await harness.fixture.whenStable();
  }

  it('moves no focus to a page opened in place of the first one opened', async () => {
    const focused = document.activeElement;

    await openedInPlace('/artefact');

    expect(document.activeElement).toBe(focused);
  });

  it('moves focus to the heading of a page opened in place of one a link opened', async () => {
    await harness.navigateByUrl('/repositories/team-app');
    await followed('Another repository');

    await openedInPlace('/artefact');

    expect([document.activeElement?.tagName, document.activeElement?.textContent?.trim()]).toEqual([
      'H1',
      'An artefact',
    ]);
  });

  it('moves focus when another page replaces the address without opening in place', async () => {
    await TestBed.inject(Router).navigateByUrl('/artefact', { replaceUrl: true });
    await harness.fixture.whenStable();

    expect(document.activeElement).toBe(heading());
  });

  it('moves no focus when a link changes only what the page shows', async () => {
    await followed('Findings');

    expect(document.activeElement?.textContent?.trim()).toBe('Findings');
  });

  it('moves focus to the heading of the page gone back to', async () => {
    await followed('An artefact');

    TestBed.inject(Location).back();
    await new Promise((resolve) => setTimeout(resolve));
    await harness.fixture.whenStable();

    expect(document.activeElement).toBe(heading());
    expect(TestBed.inject(Router).url).toBe('/artefacts');
  });

  it('announces again a page that shares its component with the one before it', async () => {
    await harness.navigateByUrl('/repositories/team-app');
    await followed('Another repository');
    let announced = 0;
    heading()!.addEventListener('focus', () => announced++);

    TestBed.inject(Location).back();
    await new Promise((resolve) => setTimeout(resolve));
    await harness.fixture.whenStable();

    expect(announced).toBe(1);
  });
});
