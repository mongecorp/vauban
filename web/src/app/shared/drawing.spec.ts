import { TestBed } from '@angular/core/testing';
import { Drawing } from './drawing';

describe('Drawing', () => {
  afterEach(() => document.documentElement.classList.remove('dark'));

  async function drawn(): Promise<HTMLImageElement> {
    const fixture = TestBed.createComponent(Drawing);
    fixture.componentRef.setInput('name', 'stone404');
    await fixture.whenStable();
    return (fixture.nativeElement as HTMLElement).querySelector('img')!;
  }

  it('is drawn by day on the light theme', async () => {
    expect((await drawn()).getAttribute('src')).toBe('drawings/stone404-light.avif');
  });

  it('is drawn by night on the dark theme', async () => {
    document.documentElement.classList.add('dark');

    expect((await drawn()).getAttribute('src')).toBe('drawings/stone404-dark.avif');
  });

  it('has no text alternative, as it only decorates', async () => {
    expect((await drawn()).getAttribute('alt')).toBe('');
  });

  it('keeps its place while it loads', async () => {
    const drawing = await drawn();

    expect(drawing.getAttribute('width')).toBe('1700');
    expect(drawing.getAttribute('height')).toBe('900');
  });
});
