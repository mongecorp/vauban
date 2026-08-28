import { Component, ViewEncapsulation } from '@angular/core';

import { HlmAvatarImports } from '@spartan-ng/helm/avatar';
import { HlmSidebarImports } from '@spartan-ng/helm/sidebar';
import { HlmDropdownMenuImports } from '@spartan-ng/helm/dropdown-menu';
import { NgIcon } from '@ng-icons/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';

@Component({
  selector: 'vb-sidebar',
  imports: [HlmSidebarImports, NgIcon, HlmDropdownMenuImports, HlmAvatarImports, HlmButtonImports],
  providers: [],
  encapsulation: ViewEncapsulation.None,
  styles: [
    `
      [hlmSidebarWrapper] {
        --sidebar-width: calc(var(--spacing) * 64);
      }
    `,
  ],
  styleUrl: './sidebar.css',
  template: `
    <div hlmSidebarWrapper class="min-h-0 flex-1">
      <hlm-sidebar
        sidebarContainerClass="top-(--header-height) h-[calc(100svh-var(--header-height))]"
      >
        <div hlmSidebarContent>
          <div hlmSidebarGroup>
            <div hlmSidebarGroupLabel>Home</div>
            <div hlmSidebarGroupContent>
              <ul hlmSidebarMenu>
                @for (item of _items.navMain; track item.title) {
                  <li hlmSidebarMenuItem>
                    <a hlmSidebarMenuButton>
                      <ng-icon [name]="item.icon" />
                      <span>{{ item.title }}</span>
                    </a>
                  </li>
                }
              </ul>
            </div>
          </div>
          <div hlmSidebarGroup>
            <div hlmSidebarGroupLabel>Home</div>
            <div hlmSidebarGroupContent>
              <ul hlmSidebarMenu>
                @for (item of _items.documents; track item.name) {
                  <li hlmSidebarMenuItem>
                    <a hlmSidebarMenuButton>
                      <ng-icon [name]="item.icon" />
                      <span>{{ item.name }}</span>
                    </a>
                    <button
                      hlmSidebarMenuAction
                      [showOnHover]="true"
                      [hlmDropdownMenuTrigger]="menu"
                    >
                      <ng-icon name="tablerDots" />
                      <span class="sr-only">More</span>
                    </button>
                  </li>
                }
                <li hlmSidebarMenuItem>
                  <a hlmSidebarMenuButton class="text-sidebar-foreground/70">
                    <ng-icon name="tablerDots" class="text-sidebar-foreground/70" />
                    <span>More</span>
                  </a>
                </li>
                <ng-template #menu>
                  <hlm-dropdown-menu class="w-24 rounded-lg">
                    <button hlmDropdownMenuItem>
                      <ng-icon name="tablerFolder" />
                      <span>Open</span>
                    </button>

                    <button hlmDropdownMenuItem>
                      <ng-icon name="tablerShare3" />
                      <span>Share</span>
                    </button>
                    <hlm-dropdown-menu-separator />
                    <button hlmDropdownMenuItem variant="destructive">
                      <ng-icon name="tablerTrash" />
                      <span>Delete</span>
                    </button>
                  </hlm-dropdown-menu>
                </ng-template>
              </ul>
            </div>
          </div>
        </div>
      </hlm-sidebar>
      <main hlmSidebarInset class="min-h-0 overflow-y-auto">
        <ng-content></ng-content>
      </main>
    </div>
  `,
})
export class Sidebar {
  protected readonly _items = {
    navMain: [
      {
        title: 'Dashboard',
        url: '#',
        icon: 'tablerDashboard',
      },
      {
        title: 'Lifecycle',
        url: '#',
        icon: 'tablerListDetails',
      },
      {
        title: 'Analytics',
        url: '#',
        icon: 'tablerChartBar',
      },
      {
        title: 'Projects',
        url: '#',
        icon: 'tablerFolder',
      },
      {
        title: 'Team',
        url: '#',
        icon: 'tablerUsers',
      },
    ],
    navClouds: [
      {
        title: 'Capture',
        icon: 'tablerCamera',
        isActive: true,
        url: '#',
        items: [
          {
            title: 'Active Proposals',
            url: '#',
          },
          {
            title: 'Archived',
            url: '#',
          },
        ],
      },
      {
        title: 'Proposal',
        icon: 'tablerFileDescription',
        url: '#',
        items: [
          {
            title: 'Active Proposals',
            url: '#',
          },
          {
            title: 'Archived',
            url: '#',
          },
        ],
      },
      {
        title: 'Prompts',
        icon: 'tablerFileAi',
        url: '#',
        items: [
          {
            title: 'Active Proposals',
            url: '#',
          },
          {
            title: 'Archived',
            url: '#',
          },
        ],
      },
    ],
    navSecondary: [
      {
        title: 'Settings',
        url: '#',
        icon: 'tablerSettings',
      },
      {
        title: 'Get Help',
        url: '#',
        icon: 'tablerHelp',
      },
      {
        title: 'Search',
        url: '#',
        icon: 'tablerSearch',
      },
    ],
    documents: [
      {
        name: 'Data Library',
        url: '#',
        icon: 'tablerDatabase',
      },
      {
        name: 'Reports',
        url: '#',
        icon: 'tablerReport',
      },
      {
        name: 'Word Assistant',
        url: '#',
        icon: 'tablerFileWord',
      },
    ],
  };
}
