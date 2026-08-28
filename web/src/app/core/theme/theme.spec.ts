import { TestBed } from '@angular/core/testing';
import { Theme } from './theme';

describe('Theme', () => {
  let listeners: ((event: MediaQueryListEvent) => void)[];

  function stubPreference(matches: boolean) {
    listeners = [];
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(prefers-color-scheme: dark)' && matches,
      addEventListener: (_: string, listener: (event: MediaQueryListEvent) => void) =>
        listeners.push(listener),
      removeEventListener: () => undefined,
    }));
  }

  function systemSwitchesTo(matches: boolean) {
    listeners.forEach((listener) => listener({ matches } as MediaQueryListEvent));
  }

  afterEach(() => {
    vi.unstubAllGlobals();
    document.documentElement.classList.remove('dark');
  });

  it('marks the document dark when the system prefers dark', () => {
    stubPreference(true);
    TestBed.inject(Theme);
    TestBed.tick();

    expect(document.documentElement.classList.contains('dark')).toBe(true);
  });

  it('leaves the document light when the system prefers light', () => {
    stubPreference(false);
    TestBed.inject(Theme);
    TestBed.tick();

    expect(document.documentElement.classList.contains('dark')).toBe(false);
  });

  it('follows the system when the preference changes at runtime', () => {
    stubPreference(false);
    TestBed.inject(Theme);
    TestBed.tick();

    systemSwitchesTo(true);
    TestBed.tick();

    expect(document.documentElement.classList.contains('dark')).toBe(true);
  });
});
