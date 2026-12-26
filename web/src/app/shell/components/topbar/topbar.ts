import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { Session } from '@core/session/session';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideChevronDown, lucideCircleUser, lucideShield } from '@ng-icons/lucide';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDropdownMenuImports } from '@spartan-ng/helm/dropdown-menu';
import { HlmSidebarImports } from '@spartan-ng/helm/sidebar';
import { QUESTIONS, WORKING_SURFACES } from '../../navigation';
import { Trail } from '../trail/trail';

/** The standalone stand-in for the platform's chrome: product, application, trail, jump. */
@Component({
  selector: 'vb-topbar',
  imports: [HlmButtonImports, HlmDropdownMenuImports, HlmSidebarImports, NgIcon, RouterLink, Trail],
  providers: [provideIcons({ lucideChevronDown, lucideCircleUser, lucideShield })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header
      class="bg-card sticky top-0 z-10 flex h-(--header-height) shrink-0 items-center gap-2 border-b px-4 sm:gap-3.5"
    >
      <button
        hlmSidebarTrigger
        srOnlyText="Open navigation"
        i18n-srOnlyText
        class="sm:hidden"
      ></button>
      <a routerLink="/supply" class="flex items-center gap-2 text-[13.5px] font-[650]">
        <ng-icon class="text-primary" name="lucideShield" aria-hidden="true" />
        <span class="sr-only sm:not-sr-only" i18n="the product's name, not translated">Vauban</span>
      </a>
      <button
        hlmBtn
        variant="outline"
        size="sm"
        class="h-7.5 text-[12.5px]"
        aria-label="Application: Supply"
        i18n-aria-label
        [hlmDropdownMenuTrigger]="applications"
        i18n
      >
        Supply
        <ng-icon name="lucideChevronDown" aria-hidden="true" />
      </button>
      <ng-template #applications>
        <hlm-dropdown-menu class="min-w-40">
          <a hlmDropdownMenuItem routerLink="/supply" aria-current="page" i18n>Supply</a>
        </hlm-dropdown-menu>
      </ng-template>
      <vb-trail class="hidden md:block" />
      <button
        hlmBtn
        variant="outline"
        size="sm"
        class="text-muted-foreground ml-auto h-7.5 justify-start text-xs font-normal sm:min-w-44"
        [hlmDropdownMenuTrigger]="jumpMenu"
        i18n
      >
        Jump to
      </button>
      <ng-template #jumpMenu>
        <hlm-dropdown-menu class="min-w-48">
          @for (entry of screens; track entry.path) {
            <a hlmDropdownMenuItem [routerLink]="entry.path">{{ entry.label }}</a>
          }
        </hlm-dropdown-menu>
      </ng-template>
      @if (signedIn(); as signedIn) {
        <button
          hlmBtn
          variant="ghost"
          size="sm"
          [attr.aria-label]="signedInAs(signedIn.principal.name)"
          [hlmDropdownMenuTrigger]="principalMenu"
        >
          <span class="flex sm:hidden"><ng-icon name="lucideCircleUser" aria-hidden="true" /></span>
          <span class="hidden max-w-48 truncate sm:inline">{{ signedIn.principal.name }}</span>
          <span class="hidden sm:flex"
            ><ng-icon name="lucideChevronDown" aria-hidden="true"
          /></span>
        </button>
        <ng-template #principalMenu>
          <hlm-dropdown-menu class="max-w-72 min-w-40">
            <hlm-dropdown-menu-label class="font-normal break-all">{{
              signedInAs(signedIn.principal.name)
            }}</hlm-dropdown-menu-label>
            <hlm-dropdown-menu-separator />
            @if (signedIn.affordances.tokens) {
              <a hlmDropdownMenuItem routerLink="/supply/settings/tokens" i18n>Get set up</a>
            }
            @if (signedIn.affordances.secondFactors) {
              <a hlmDropdownMenuItem routerLink="/supply/settings/second-factors" i18n>
                Your second factors
              </a>
            }
            <hlm-dropdown-menu-separator />
            <button hlmDropdownMenuItem type="button" (click)="signOut()" i18n>Sign out</button>
          </hlm-dropdown-menu>
        </ng-template>
      }
    </header>
  `,
})
export class Topbar {
  private readonly session = inject(Session);
  private readonly router = inject(Router);

  protected readonly screens = [...QUESTIONS, ...WORKING_SURFACES];

  protected readonly signedIn = computed(() => {
    const state = this.session.state();
    return state.status === 'authenticated' ? state.view : undefined;
  });

  protected signedInAs(name: string): string {
    return $localize`Signed in as ${name}:name:`;
  }

  protected async signOut(): Promise<void> {
    await this.session.signOut();
    await this.router.navigateByUrl('/login');
  }
}
