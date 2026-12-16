import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { asksBeforeLosingASecret, ShowsASecret } from './leave-guard';

@Component({ template: '' })
class ShowingPage implements ShowsASecret {
  readonly leavingQuestion = signal<string | undefined>(
    'Leave? The token jordan-laptop is shown only here, and leaving loses it.',
  );
}

@Component({ template: '' })
class ElsewherePage {}

describe('asksBeforeLosingASecret', () => {
  async function onShowingPage() {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          { path: 'showing', component: ShowingPage, canDeactivate: [asksBeforeLosingASecret] },
          { path: 'elsewhere', component: ElsewherePage },
        ]),
      ],
    });
    const harness = await RouterTestingHarness.create();
    const page = await harness.navigateByUrl('/showing', ShowingPage);
    return { harness, page };
  }

  afterEach(() => vi.restoreAllMocks());

  it('asks the page’s own question before leaving a page that shows a secret', async () => {
    const asked = vi.spyOn(window, 'confirm').mockReturnValue(false);
    await onShowingPage();

    await TestBed.inject(Router).navigateByUrl('/elsewhere');

    expect(asked).toHaveBeenCalledWith(
      'Leave? The token jordan-laptop is shown only here, and leaving loses it.',
    );
    expect(TestBed.inject(Router).url).toBe('/showing');
  });

  it('leaves once the person agrees to lose the secret', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    await onShowingPage();

    await TestBed.inject(Router).navigateByUrl('/elsewhere');

    expect(TestBed.inject(Router).url).toBe('/elsewhere');
  });

  it('leaves without asking once no secret is shown', async () => {
    const asked = vi.spyOn(window, 'confirm');
    const { page } = await onShowingPage();
    page.leavingQuestion.set(undefined);

    await TestBed.inject(Router).navigateByUrl('/elsewhere');

    expect(asked).not.toHaveBeenCalled();
    expect(TestBed.inject(Router).url).toBe('/elsewhere');
  });
});
