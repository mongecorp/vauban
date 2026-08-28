import { Component } from '@angular/core';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { HlmAvatarImports } from '@spartan-ng/helm/avatar';
import { HlmDropdownMenuImports } from '@spartan-ng/helm/dropdown-menu';
import { lucideShield } from '@ng-icons/lucide';

@Component({
  imports: [HlmDropdownMenuImports, HlmAvatarImports, NgIcon],
  providers: [provideIcons({ lucideShield })],
  selector: 'vb-topbar',
  styleUrl: './topbar.css',
  template: `
    <header
      class="bg-card sticky top-0 z-10 flex h-(--header-height) shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-(--header-height)"
    >
      <div class="flex w-full items-center gap-1 px-4 lg:gap-2 lg:px-6">
        <ng-icon class="text-primary)" name="lucideShield" />
        <h1 class="text-base font-medium">Vauban</h1>
        <div class="ml-auto flex items-center gap-2">
          <a [hlmDropdownMenuTrigger]="userMenu">
            <hlm-avatar class="size-8">
              <img [src]="_items.user.avatar" alt="avatar" hlmAvatarImage />
              <span class="bg-muted)" hlmAvatarFallback>SP</span>
            </hlm-avatar>
          </a>
          <ng-template #userMenu>
            <hlm-dropdown-menu class="min-w-56">
              <hlm-dropdown-menu-label>
                <div class="flex items-center gap-2 px-1 py-1.5 text-left text-sm">
                  <hlm-avatar class="size-8">
                    <img [src]="_items.user.avatar" alt="avatar" hlmAvatarImage />
                    <span class="bg-muted)" hlmAvatarFallback>SP</span>
                  </hlm-avatar>
                  <div class="grid flex-1 text-left text-sm leading-tight">
                    <span class="truncate font-medium">{{ _items.user.name }}</span>
                    <span class="text-muted-foreground truncate text-xs">
                      {{ _items.user.email }}
                    </span>
                  </div>
                </div>
              </hlm-dropdown-menu-label>
              <hlm-dropdown-menu-separator />
              <hlm-dropdown-menu-group> </hlm-dropdown-menu-group>
              <hlm-dropdown-menu-separator />
              <button hlmDropdownMenuItem>
                <ng-icon name="tablerLogout" />
                <span>Logout</span>
              </button>
            </hlm-dropdown-menu>
          </ng-template>
        </div>
      </div>
    </header>
  `,
})
export class Topbar {
  protected readonly _items = {
    user: {
      name: 'spartan',
      email: 'me@spartan.ng',
      avatar: '/assets/avatar.png',
    },
  };
}
