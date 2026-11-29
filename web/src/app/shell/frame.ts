import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { HlmSidebarImports } from '@spartan-ng/helm/sidebar';
import { Rail } from './components/rail/rail';
import { Topbar } from './components/topbar/topbar';

/** The authenticated frame under /supply, mounted once: top bar, rail, and the screen. */
@Component({
  selector: 'vb-frame',
  imports: [HlmSidebarImports, RouterOutlet, Rail, Topbar],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="[--header-height:calc(var(--spacing)*12+1px)] flex h-svh flex-col overflow-hidden">
      <vb-topbar />
      <div hlmSidebarWrapper class="min-h-0 flex-1 [--sidebar-width:calc(var(--spacing)*64)]">
        <hlm-sidebar
          sidebarContainerClass="top-(--header-height) h-[calc(100svh-var(--header-height))]"
        >
          <div hlmSidebarContent>
            <vb-rail />
          </div>
        </hlm-sidebar>
        <main hlmSidebarInset class="min-h-0 overflow-y-auto">
          <router-outlet />
        </main>
      </div>
    </div>
  `,
})
export class Frame {}
