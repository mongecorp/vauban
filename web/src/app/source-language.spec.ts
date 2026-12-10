import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';

@Component({
  template: `<p i18n>No artefacts yet.</p>`,
})
class MarkedText {}

describe('text marked for translation', () => {
  it('renders in English, the source language', () => {
    const fixture = TestBed.createComponent(MarkedText);
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toBe('No artefacts yet.');
  });

  it('renders from TypeScript in English, the source language', () => {
    expect($localize`No artefacts yet.`).toBe('No artefacts yet.');
  });
});
