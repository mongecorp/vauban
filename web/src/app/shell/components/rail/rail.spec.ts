import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { components } from '@contract';
import { FrameState } from '../../frame-state';
import { Rail } from './rail';

type FrameView = components['schemas']['FrameView'];

const ADMINISTERING: FrameView = {
  mode: 'standalone',
  advisorySet: 42,
  gettingStarted: { done: 3, of: 5 },
  findings: 12,
  expiringWaivers: 3,
};

describe('Rail', () => {
  function shown(view: FrameView | undefined) {
    TestBed.configureTestingModule({
      imports: [Rail],
      providers: [provideRouter([]), { provide: FrameState, useValue: { view: signal(view) } }],
    });
    const fixture = TestBed.createComponent(Rail);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  function links(rail: HTMLElement) {
    return Array.from(rail.querySelectorAll('a'), (link) =>
      (link.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  it('leads to Get started first, saying how far it has come, until it is complete', () => {
    const rail = shown(ADMINISTERING);

    expect(links(rail)[0]).toBe('Get started 3 of 5 steps done');
    expect(rail.querySelector('a')?.getAttribute('href')).toBe('/supply/start');
  });

  it('no longer leads to Get started once it is complete', () => {
    const rail = shown({ ...ADMINISTERING, gettingStarted: undefined });

    expect(links(rail)).not.toContain(expect.stringContaining('Get started'));
  });

  it('counts the findings and the waivers expiring soon, in words', () => {
    const rail = shown(ADMINISTERING);

    expect(links(rail)).toContain('Findings 12 advisories found');
    expect(links(rail)).toContain('Waivers 3 expiring soon');
  });

  it('counts nothing the caller is not shown', () => {
    const rail = shown({ mode: 'standalone', advisorySet: 42 });

    expect(links(rail)).toContain('Findings');
    expect(links(rail)).toContain('Waivers');
  });

  it('shows the rail before the frame is read', () => {
    const rail = shown(undefined);

    expect(links(rail)[0]).toBe('Overview');
  });
});
