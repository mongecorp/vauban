import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { InFlight, Sending } from './sending';

@Component({
  imports: [Sending],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form (submit)="submitted($event)">
      <button type="submit" [vbSending]="inFlight.has('send')">Send</button>
    </form>
    <button type="button" [vbSending]="inFlight.has('send')" (click)="send()">Send</button>
  `,
})
class Screen {
  readonly inFlight = new InFlight();
  readonly answers: (() => void)[] = [];
  readonly refusals: (() => void)[] = [];
  timesPressed = 0;
  timesSubmitted = 0;

  submitted(event: Event): void {
    event.preventDefault();
    this.timesSubmitted += 1;
  }

  send(): Promise<void | undefined> {
    this.timesPressed += 1;
    return this.inFlight.once(
      'send',
      () =>
        new Promise((answer, refuse) => {
          this.answers.push(answer);
          this.refusals.push(refuse);
        }),
    );
  }
}

describe('Sending', () => {
  let fixture: ComponentFixture<Screen>;
  let screen: Screen;

  const buttons = () => [
    ...(fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button'),
  ];

  beforeEach(async () => {
    fixture = TestBed.createComponent(Screen);
    screen = fixture.componentInstance;
    await fixture.whenStable();
  });

  it('lets a button that sends nothing be pressed', () => {
    buttons()[0].click();

    expect(screen.timesSubmitted).toBe(1);
    expect(buttons()[0].hasAttribute('aria-busy')).toBe(false);
  });

  it('keeps every click while the answer is awaited, submissions included', async () => {
    const [submit, send] = buttons();
    send.click();
    await fixture.whenStable();

    send.click();
    submit.click();

    expect(send.getAttribute('aria-busy')).toBe('true');
    expect([screen.timesPressed, screen.timesSubmitted]).toEqual([1, 0]);
  });

  it('sends once when clicks outrun the screen', () => {
    for (let click = 0; click < 25; click += 1) {
      buttons()[1].click();
    }

    expect(screen.answers).toHaveLength(1);
  });

  it('may be pressed again once answered', async () => {
    buttons()[1].click();
    screen.answers[0]();
    await fixture.whenStable();

    expect(buttons()[1].hasAttribute('aria-busy')).toBe(false);
    buttons()[1].click();

    expect(screen.answers).toHaveLength(2);
  });

  it('may be pressed again once the sending fails', async () => {
    const sent = screen.send();
    screen.refusals[0]();

    await expect(sent).rejects.toBeUndefined();
    expect(screen.inFlight.has('send')).toBe(false);
  });

  it('keeps apart what goes by another name', async () => {
    const inFlight = new InFlight();
    void inFlight.once('approve sam', () => new Promise(() => undefined));

    expect(inFlight.has('approve robin')).toBe(false);
    await expect(inFlight.once('approve robin', async () => 'sent')).resolves.toBe('sent');
  });
});
