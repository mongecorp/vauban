import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { components } from '@contract';
import { FrameState } from '../../frame-state';
import { InstallFooter } from './install-footer';

type FrameView = components['schemas']['FrameView'];

describe('InstallFooter', () => {
  function shown(view: FrameView | undefined) {
    TestBed.configureTestingModule({
      imports: [InstallFooter],
      providers: [{ provide: FrameState, useValue: { view: signal(view) } }],
    });
    const fixture = TestBed.createComponent(InstallFooter);
    fixture.detectChanges();
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  it('says the install answers alone, and the advisory set verdicts stand on', () => {
    expect(shown({ mode: 'standalone', advisorySet: 42 })).toBe('Standalone · advisory set 42');
  });

  it('says nothing before the frame is read', () => {
    expect(shown(undefined)).toBe('');
  });
});
