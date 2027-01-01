import { ChangeDetectionStrategy, Component, DestroyRef, DOCUMENT, inject } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import {
  HlmSidebarImports,
  HlmSidebarService,
  provideHlmSidebarConfig,
} from '@spartan-ng/helm/sidebar';
import { Toasts } from '@core/toasts/toasts';
import { HlmToasterImports } from '@spartan-ng/helm/sonner';
import { InstallFooter } from './components/install-footer/install-footer';
import { Rail } from './components/rail/rail';
import { ReEnrolmentBanner } from './components/re-enrolment-banner/re-enrolment-banner';
import { Topbar } from './components/topbar/topbar';
import { FrameState } from './frame-state';

/** The authenticated frame under /supply, mounted once: top bar, rail, and the screen.
 * the rail collapses to icons below 1024 px and becomes a sheet below 640 px. */
@Component({
  selector: 'vb-frame',
  imports: [
    HlmSidebarImports,
    HlmToasterImports,
    InstallFooter,
    RouterOutlet,
    Rail,
    ReEnrolmentBanner,
    Topbar,
  ],
  providers: [
    provideHlmSidebarConfig({ mobileBreakpoint: '639.98px', sidebarWidth: '16rem' }),
    HlmSidebarService,
    FrameState,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="[--header-height:calc(var(--spacing)*12+1px)] flex h-svh flex-col overflow-hidden">
      <vb-topbar />
      <div hlmSidebarWrapper class="min-h-0 flex-1">
        <hlm-sidebar
          collapsible="icon"
          srOnlySheetTitle="Navigation"
          i18n-srOnlySheetTitle
          srOnlySheetDescription="The screens of Supply."
          i18n-srOnlySheetDescription
          sidebarContainerClass="top-(--header-height) h-[calc(100svh-var(--header-height))]"
        >
          <div hlmSidebarContent>
            <vb-rail />
          </div>
          <div hlmSidebarFooter>
            <vb-install-footer />
          </div>
        </hlm-sidebar>
        <main hlmSidebarInset tabindex="0" class="min-h-0 min-w-0 overflow-y-auto wrap-break-word">
          <vb-re-enrolment-banner />
          <router-outlet />
        </main>
      </div>
    </div>
    <hlm-toaster
      richColors
      expand
      closeButton
      [toastOptions]="toastOptions"
      (focusin)="toasts.entered($event)"
    />
  `,
})
export class Frame {
  protected readonly toasts = inject(Toasts);
  protected readonly toastOptions = { classes: { toast: 'rounded-sm!' } };

  constructor() {
    const sidebar = inject(HlmSidebarService);
    const narrow = inject(DOCUMENT).defaultView?.matchMedia('(max-width: 1023.98px)');
    const collapseWhenNarrow = () => sidebar.setOpen(!narrow?.matches);
    collapseWhenNarrow();
    narrow?.addEventListener('change', collapseWhenNarrow);
    const frame = inject(FrameState);
    frame.start();
    inject(DestroyRef).onDestroy(() => {
      narrow?.removeEventListener('change', collapseWhenNarrow);
      frame.stop();
    });
  }
}
