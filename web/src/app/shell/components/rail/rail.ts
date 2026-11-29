import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import {
  lucideCrosshair,
  lucideDatabase,
  lucideFileCheck,
  lucideLayoutDashboard,
  lucidePackage,
  lucideScale,
  lucideScrollText,
  lucideSettings,
  lucideTriangleAlert,
} from '@ng-icons/lucide';
import { HlmSidebarImports } from '@spartan-ng/helm/sidebar';
import { QUESTIONS, RailEntry, WORKING_SURFACES } from '../../navigation';

@Component({
  selector: 'vb-rail',
  imports: [HlmSidebarImports, NgIcon, RouterLink, RouterLinkActive],
  providers: [
    provideIcons({
      lucideCrosshair,
      lucideDatabase,
      lucideFileCheck,
      lucideLayoutDashboard,
      lucidePackage,
      lucideScale,
      lucideScrollText,
      lucideSettings,
      lucideTriangleAlert,
    }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav aria-label="Supply">
      @for (group of groups; track $index) {
        <div hlmSidebarGroup>
          <ul hlmSidebarMenu>
            @for (entry of group; track entry.path) {
              <li hlmSidebarMenuItem>
                <a
                  hlmSidebarMenuButton
                  [routerLink]="entry.path"
                  routerLinkActive
                  #link="routerLinkActive"
                  [routerLinkActiveOptions]="{ exact: entry.isExact }"
                  ariaCurrentWhenActive="page"
                  [isActive]="link.isActive"
                >
                  <ng-icon [name]="entry.icon" aria-hidden="true" />
                  <span>{{ entry.label }}</span>
                </a>
              </li>
            }
          </ul>
        </div>
      }
    </nav>
  `,
})
export class Rail {
  protected readonly groups: readonly (readonly RailEntry[])[] = [QUESTIONS, WORKING_SURFACES];
}
