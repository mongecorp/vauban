import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Topbar } from './topbar';

describe('Topbar', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Topbar],
      providers: [provideRouter([])],
    }).compileComponents();
  });

  it('names the product with a link home to the overview', async () => {
    const fixture = TestBed.createComponent(Topbar);
    await fixture.whenStable();
    const home = (fixture.nativeElement as HTMLElement).querySelector('a');

    expect(home?.textContent?.trim()).toBe('Vauban');
    expect(home?.getAttribute('href')).toBe('/supply');
  });

  it('leaves the page heading to the screen', async () => {
    const fixture = TestBed.createComponent(Topbar);
    await fixture.whenStable();

    expect((fixture.nativeElement as HTMLElement).querySelector('h1')).toBeNull();
  });
});
