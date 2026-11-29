import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideShield } from '@ng-icons/lucide';

@Component({
  selector: 'vb-topbar',
  imports: [NgIcon, RouterLink],
  providers: [provideIcons({ lucideShield })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header
      class="bg-card sticky top-0 z-10 flex h-(--header-height) shrink-0 items-center border-b"
    >
      <a routerLink="/supply" class="flex items-center gap-2 px-4 font-medium lg:px-6">
        <ng-icon class="text-primary" name="lucideShield" aria-hidden="true" />
        <span>Vauban</span>
      </a>
    </header>
  `,
})
export class Topbar {}
