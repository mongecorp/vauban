import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Page } from './page';

@Component({
  imports: [Page],
  template: `
    <section vbPage id="list"></section>
    <section vbPage reading id="form"></section>
  `,
})
class Pages {}

describe('Page', () => {
  function frame(id: string): DOMTokenList {
    const fixture = TestBed.createComponent(Pages);
    fixture.detectChanges();
    return (fixture.nativeElement as HTMLElement).querySelector(`#${id}`)!.classList;
  }

  it('gives a list the full measure and the padding every page shares', () => {
    expect(Array.from(frame('list'))).toEqual(
      expect.arrayContaining(['max-w-7xl', 'p-6', 'lg:px-10']),
    );
  });

  it('keeps a form or a page that is read to the reading measure', () => {
    expect(frame('form')).toContain('max-w-3xl');
    expect(frame('form')).not.toContain('max-w-7xl');
  });
});
