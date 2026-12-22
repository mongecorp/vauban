import { Component, inject, signal } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { PageFocus } from './shell/page-focus';

@Component({
  imports: [RouterOutlet],
  selector: 'vb-root',
  styleUrl: './app.css',
  templateUrl: './app.html',
})
export class App {
  protected readonly title = signal('Vauban');

  constructor() {
    inject(PageFocus).start();
  }
}
