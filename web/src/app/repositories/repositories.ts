import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { Refusal } from '@shared/refusal';
import { DeclaredRepositories } from './declared-repositories';

/** Repositories: one flat list, filtered rather than nested. */
@Component({
  selector: 'vb-repositories',
  imports: [HlmInputImports, HlmLabelImports, Refusal, RouterLink],
  providers: [DeclaredRepositories],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-4xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Repositories</h1>
        <p class="text-muted-foreground" i18n>
          The repositories you may read, and how each is set.
        </p>
      </header>
      @if (!declared.isServed()) {
        <p class="text-muted-foreground" i18n>This install serves no repositories.</p>
      } @else {
        <form
          class="flex flex-wrap items-end gap-4"
          role="search"
          aria-label="Filter repositories"
          i18n-aria-label
        >
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-kind" i18n>Kind</label>
            <select hlmInput id="repository-kind" (change)="narrow('kind', $event)">
              <option value="" i18n>Any</option>
              <option value="local" i18n>Local</option>
              <option value="remote" i18n>Remote</option>
              <option value="virtual" i18n>Virtual</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-ecosystem" i18n>Ecosystem</label>
            <select hlmInput id="repository-ecosystem" (change)="narrow('ecosystem', $event)">
              <option value="" i18n>Any</option>
              <option value="oci" i18n>OCI</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-enforcement" i18n>Enforcement</label>
            <select hlmInput id="repository-enforcement" (change)="narrow('enforcement', $event)">
              <option value="" i18n>Any</option>
              <option value="enabled" i18n>Enforced</option>
              <option value="disabled" i18n>Not enforced</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-prefix" i18n>Name starts with</label>
            <input
              hlmInput
              type="search"
              id="repository-prefix"
              placeholder="released/"
              i18n-placeholder
              (input)="narrow('prefix', $event)"
            />
          </div>
        </form>
        @if (declared.refusal(); as refusal) {
          <vb-refusal [problem]="refusal" />
        }
        @if (declared.repositories(); as repositories) {
          <table class="w-full text-left text-sm">
            <thead class="text-muted-foreground text-xs uppercase">
              <tr>
                <th scope="col" class="p-2" i18n>Name</th>
                <th scope="col" class="p-2" i18n>Kind</th>
                <th scope="col" class="p-2" i18n>Ecosystem</th>
                <th scope="col" class="p-2" i18n>Enforcement</th>
              </tr>
            </thead>
            <tbody class="divide-y">
              @for (repository of repositories; track repository.name) {
                <tr>
                  <td class="p-2">
                    <a
                      class="underline-offset-4 hover:underline"
                      [routerLink]="'/supply/repositories/' + repository.name"
                    >
                      {{ repository.name }}
                    </a>
                    @if (repository.isRetired) {
                      <span class="text-muted-foreground ml-2 rounded border px-1.5 text-xs" i18n>
                        No longer declared
                      </span>
                    }
                  </td>
                  <td class="p-2">{{ repository.kind }}</td>
                  <td class="p-2">{{ repository.ecosystem }}</td>
                  <td class="p-2">
                    @if (repository.isEnforcementEnabled) {
                      <ng-container i18n>Enforced</ng-container>
                    } @else {
                      <ng-container i18n>Not enforced</ng-container>
                    }
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="4" class="text-muted-foreground p-2" i18n>No repository matches.</td>
                </tr>
              }
            </tbody>
          </table>
        }
      }
    </section>
  `,
})
export class Repositories implements OnInit {
  protected readonly declared = inject(DeclaredRepositories);

  ngOnInit(): Promise<void> {
    return this.declared.load();
  }

  protected narrow(filter: 'kind' | 'ecosystem' | 'enforcement' | 'prefix', event: Event) {
    const value = (event.target as HTMLInputElement | HTMLSelectElement).value;
    return this.declared.narrow({ [filter]: value });
  }
}
