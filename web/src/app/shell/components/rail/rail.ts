import { NgTemplateOutlet } from '@angular/common';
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
  imports: [HlmSidebarImports, NgIcon, NgTemplateOutlet, RouterLink, RouterLinkActive],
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
      <div hlmSidebarGroup>
        <div hlmSidebarGroupLabel class="tracking-wide uppercase">Supply</div>
        <ng-container *ngTemplateOutlet="entries; context: { $implicit: questions }" />
      </div>
      <hlm-sidebar-separator />
      <div hlmSidebarGroup>
        <ng-container *ngTemplateOutlet="entries; context: { $implicit: workingSurfaces }" />
      </div>
    </nav>

    <ng-template #entries let-group>
      <ul hlmSidebarMenu>
        @for (entry of group; track entry.path) {
          <li hlmSidebarMenuItem>
            <a
              hlmSidebarMenuButton
              class="data-active:bg-primary/15 data-active:text-sidebar-foreground data-active:font-semibold"
              [tooltip]="entry.label"
              [routerLink]="entry.path"
              routerLinkActive
              #link="routerLinkActive"
              [routerLinkActiveOptions]="{ exact: entry.isExact }"
              ariaCurrentWhenActive="page"
              [isActive]="link.isActive"
            >
              <ng-icon
                class="hidden! group-data-[collapsible=icon]:inline-flex!"
                [name]="entry.icon"
                aria-hidden="true"
              />
              <span>{{ entry.label }}</span>
            </a>
          </li>
        }
      </ul>
    </ng-template>
  `,
})
export class Rail {
  protected readonly questions: readonly RailEntry[] = QUESTIONS;
  protected readonly workingSurfaces: readonly RailEntry[] = WORKING_SURFACES;
}
