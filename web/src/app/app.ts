import { Component, signal } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { Topbar } from './shell/components/topbar/topbar';
import { Sidebar } from './shell/components/sidebar/sidebar';

@Component({
  imports: [RouterOutlet, Topbar, Sidebar],
  selector: 'vb-root',
  styleUrl: './app.css',
  templateUrl: './app.html',
})
export class App {
  protected readonly title = signal('Vauban');
}
