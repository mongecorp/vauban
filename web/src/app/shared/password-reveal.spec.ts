import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { PasswordReveal } from './password-reveal';

@Component({
  imports: [PasswordReveal],
  template: `
    <form (submit)="isSubmitted = true; $event.preventDefault()">
      <input id="secret" [type]="reveal.type()" />
      <vb-password-reveal #reveal controls="secret" />
    </form>
  `,
})
class Host {
  isSubmitted = false;
}

describe('PasswordReveal', () => {
  let fixture: ComponentFixture<Host>;

  beforeEach(() => {
    fixture = TestBed.createComponent(Host);
    fixture.detectChanges();
  });

  function control() {
    return (fixture.nativeElement as HTMLElement).querySelector('button') as HTMLButtonElement;
  }

  function field() {
    return (fixture.nativeElement as HTMLElement).querySelector('#secret') as HTMLInputElement;
  }

  function pressed() {
    control().click();
    fixture.detectChanges();
  }

  it('offers to show a hidden password, naming what it controls', () => {
    expect(field().type).toBe('password');
    expect(control().getAttribute('aria-label')).toBe('Show password');
    expect(control().getAttribute('aria-pressed')).toBe('false');
    expect(control().getAttribute('aria-controls')).toBe('secret');
  });

  it('shows the password when pressed, keeping its name and reading as pressed', () => {
    pressed();

    expect(field().type).toBe('text');
    expect(control().getAttribute('aria-label')).toBe('Show password');
    expect(control().getAttribute('aria-pressed')).toBe('true');
  });

  it('hides it again when pressed again', () => {
    pressed();
    pressed();

    expect(field().type).toBe('password');
  });

  it('never submits the form it sits in', () => {
    pressed();

    expect(fixture.componentInstance.isSubmitted).toBe(false);
  });
});
