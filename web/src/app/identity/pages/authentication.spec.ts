import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { AuthenticationPage } from './authentication';

@Component({ template: '' })
class Screen {}

describe('AuthenticationPage', () => {
  function rendered(): HTMLElement {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const fixture = TestBed.createComponent(AuthenticationPage);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  it('leads from the product name to the overview', () => {
    const brand = Array.from(rendered().querySelectorAll('a')).find((link) =>
      link.textContent?.includes('Vauban'),
    );

    expect(brand?.getAttribute('href')).toBe('/supply');
  });

  async function met(url: string): Promise<HTMLImageElement | null> {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          {
            path: '',
            component: AuthenticationPage,
            data: { drawing: 'signin' },
            children: [
              { path: 'login', component: Screen },
              { path: 'join', component: Screen, data: { drawing: 'gate-served' } },
            ],
          },
          {
            path: '**',
            component: AuthenticationPage,
            children: [{ path: '**', component: Screen }],
          },
        ]),
      ],
    });
    const harness = await RouterTestingHarness.create(url);
    return (harness.routeNativeElement as HTMLElement).querySelector('img');
  }

  it('draws the foot of the wall beside signing in', async () => {
    expect((await met('/login'))?.getAttribute('src')).toContain('signin');
  });

  it('draws the gate with its bridge down beside an invitation', async () => {
    expect((await met('/join'))?.getAttribute('src')).toContain('gate-served');
  });

  it('leaves the whole page to an address nothing answers', async () => {
    expect(await met('/lgin')).toBeNull();
  });
});
