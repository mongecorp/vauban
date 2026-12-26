import { NgTemplateOutlet } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import {
  lucideCrosshair,
  lucideDatabase,
  lucideFileCheck,
  lucideLayoutDashboard,
  lucideListChecks,
  lucidePackage,
  lucideScale,
  lucideScrollText,
  lucideSettings,
  lucideTriangleAlert,
} from '@ng-icons/lucide';
import { HlmSidebarImports } from '@spartan-ng/helm/sidebar';
import { FrameState } from '../../frame-state';
import { GET_STARTED, QUESTIONS, RailEntry, WORKING_SURFACES } from '../../navigation';

@Component({
  selector: 'vb-rail',
  imports: [HlmSidebarImports, NgIcon, NgTemplateOutlet, RouterLink, RouterLinkActive],
  providers: [
    provideIcons({
      lucideCrosshair,
      lucideDatabase,
      lucideFileCheck,
      lucideLayoutDashboard,
      lucideListChecks,
      lucidePackage,
      lucideScale,
      lucideScrollText,
      lucideSettings,
      lucideTriangleAlert,
    }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav aria-label="Supply" i18n-aria-label>
      <div hlmSidebarGroup class="px-2 pt-3 pb-0">
        <div
          hlmSidebarGroupLabel
          class="h-auto px-2.5 pt-1.5 pb-2 text-[10px] leading-3 font-semibold tracking-[0.08em] uppercase"
          i18n
        >
          Supply
        </div>
        @if (frame.view()?.gettingStarted; as progress) {
          <ul hlmSidebarMenu class="gap-0.5">
            <ng-container
              *ngTemplateOutlet="
                railEntry;
                context: {
                  $implicit: getStarted,
                  count: stepsOf(progress.done, progress.of),
                  meaning: stepsDone,
                }
              "
            />
          </ul>
        }
        <ng-container *ngTemplateOutlet="entries; context: { $implicit: questions }" />
      </div>
      <hlm-sidebar-separator class="mx-4.5 my-2.5" />
      <div hlmSidebarGroup class="px-2 py-0">
        <ng-container *ngTemplateOutlet="entries; context: { $implicit: workingSurfaces }" />
      </div>
    </nav>

    <ng-template #entries let-group>
      <ul hlmSidebarMenu class="gap-0.5">
        @for (entry of group; track entry.path) {
          <ng-container
            *ngTemplateOutlet="
              railEntry;
              context: {
                $implicit: entry,
                count: countOf(entry),
                meaning: entry.count?.meaning,
              }
            "
          />
        }
      </ul>
    </ng-template>

    <ng-template #railEntry let-entry let-count="count" let-meaning="meaning">
      <li hlmSidebarMenuItem>
        <a
          hlmSidebarMenuButton
          class="h-auto px-2.5 py-[7px] text-[13.5px] leading-normal data-active:bg-primary data-active:text-primary-foreground data-active:hover:bg-primary data-active:hover:text-primary-foreground data-active:font-semibold"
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
          @if (count !== undefined && count !== null) {
            <span
              hlmSidebarMenuBadge
              class="text-muted-foreground in-data-active:text-primary-foreground top-[9px]! text-[11px] font-normal"
            >
              {{ count }}<span class="sr-only"> {{ meaning }}</span>
            </span>
          }
        </a>
      </li>
    </ng-template>
  `,
})
export class Rail {
  protected readonly frame = inject(FrameState);
  protected readonly getStarted: RailEntry = GET_STARTED;

  protected countOf(entry: RailEntry): number | null | undefined {
    return entry.count && this.frame.view()?.[entry.count.of];
  }
  protected stepsOf(done: number, of: number): string {
    return $localize`${done}:done: of ${of}:of:`;
  }
  protected readonly stepsDone = $localize`steps done`;
  protected readonly questions: readonly RailEntry[] = QUESTIONS;
  protected readonly workingSurfaces: readonly RailEntry[] = WORKING_SURFACES;
}
