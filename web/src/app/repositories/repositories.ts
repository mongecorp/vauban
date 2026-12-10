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
        <h1 class="text-2xl font-semibold">Repositories</h1>
        <p class="text-muted-foreground">The repositories you may read, and how each is set.</p>
      </header>
      @if (!declared.isServed()) {
        <p class="text-muted-foreground">This install serves no repositories.</p>
      } @else {
        <form class="flex flex-wrap items-end gap-4" role="search" aria-label="Filter repositories">
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-kind">Kind</label>
            <select hlmInput id="repository-kind" (change)="narrow('kind', $event)">
              <option value="">Any</option>
              <option value="local">Local</option>
              <option value="remote">Remote</option>
              <option value="virtual">Virtual</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-ecosystem">Ecosystem</label>
            <select hlmInput id="repository-ecosystem" (change)="narrow('ecosystem', $event)">
              <option value="">Any</option>
              <option value="oci">OCI</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-enforcement">Enforcement</label>
            <select hlmInput id="repository-enforcement" (change)="narrow('enforcement', $event)">
              <option value="">Any</option>
              <option value="enabled">Enforced</option>
              <option value="disabled">Not enforced</option>
            </select>
          </div>
          <div class="flex flex-col gap-1">
            <label hlmLabel for="repository-prefix">Name starts with</label>
            <input
              hlmInput
              type="search"
              id="repository-prefix"
              placeholder="released/"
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
                <th scope="col" class="p-2">Name</th>
                <th scope="col" class="p-2">Kind</th>
                <th scope="col" class="p-2">Ecosystem</th>
                <th scope="col" class="p-2">Enforcement</th>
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
                      <span class="text-muted-foreground ml-2 rounded border px-1.5 text-xs">
                        No longer declared
                      </span>
                    }
                  </td>
                  <td class="p-2">{{ repository.kind }}</td>
                  <td class="p-2">{{ repository.ecosystem }}</td>
                  <td class="p-2">
                    {{ repository.isEnforcementEnabled ? 'Enforced' : 'Not enforced' }}
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="4" class="text-muted-foreground p-2">No repository matches.</td>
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
