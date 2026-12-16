import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { AuthenticationPage } from './authentication';

describe('AuthenticationPage', () => {
  function rendered(): HTMLElement {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const fixture = TestBed.createComponent(AuthenticationPage);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  it('gives the backdrop no text alternative, as it only decorates', () => {
    expect(rendered().querySelector('img')?.getAttribute('alt')).toBe('');
  });

  it('leads from the product name to the overview', () => {
    const brand = Array.from(rendered().querySelectorAll('a')).find((link) =>
      link.textContent?.includes('Vauban'),
    );

    expect(brand?.getAttribute('href')).toBe('/supply');
  });
});
