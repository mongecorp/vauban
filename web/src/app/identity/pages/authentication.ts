import { ChangeDetectionStrategy, Component, ViewEncapsulation } from '@angular/core';
import { RouterOutlet, RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideShield } from '@ng-icons/lucide';
import { LoginForm } from '../components/login-form';

@Component({
  selector: 'vb-login',
  imports: [RouterOutlet, RouterLink, LoginForm, NgIcon],
  providers: [provideIcons({ lucideShield })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main class="grid min-h-svh lg:grid-cols-2">
      <div class="flex flex-col gap-4 p-6 md:p-10">
        <div class="flex justify-center gap-2 md:justify-start">
          <a routerLink="." class="flex items-center gap-2 font-medium">
            <div
              class="bg-primary text-primary-foreground flex size-6 items-center justify-center rounded-md"
            >
              <ng-icon name="lucideShield" class="text-base" />
            </div>
            <span i18n="the product's name, not translated">Vauban</span>
          </a>
        </div>
        <div class="flex flex-1 items-center justify-center">
          <div class="w-full max-w-xs">
            <router-outlet />
          </div>
        </div>
      </div>
      <div class="bg-muted relative hidden lg:block">
        <img
          [src]="backdrop"
          alt="Image"
          i18n-alt
          class="absolute inset-0 h-full w-full object-cover brightness-80 dark:brightness-[0.3] dark:grayscale"
        />
      </div>
    </main>
  `,
})
export class AuthenticationPage {
  protected readonly backdrop = `authentication/${(Date.now() % 4) + 1}.png`;
}
