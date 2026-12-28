import { ChangeDetectionStrategy, Component, inject, input, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { ListStatement } from '@shared/list-statement';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { TableImports } from '@shared/table';
import { Works } from '@shared/works';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { RepositorySource } from './components/repository-source';
import { DeclaredRepositories } from './declared-repositories';
import { ECOSYSTEMS, ecosystemSaid } from '@shared/ecosystem';
import { keepInAddress } from '@shared/filters-in-address';
import { kindSaid } from './words';
import { Page } from '@shared/page';

/** Repositories: one flat list, filtered rather than nested. */
@Component({
  selector: 'vb-repositories',
  imports: [
    Page,
    HlmInputImports,
    HlmLabelImports,
    ListStatement,
    HlmSkeletonImports,
    Refusal,
    RepositorySource,
    RouterLink,
    Sign,
    TableImports,
    Works,
  ],
  providers: [DeclaredRepositories],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 id="repositories" class="page-title" i18n>Repositories</h1>
        <p class="text-muted-foreground text-sm" i18n>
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
          <div class="flex min-w-64 flex-1 flex-col gap-1">
            <label hlmLabel for="repository-prefix" i18n>Name starts with</label>
            <input
              hlmInput
              type="search"
              id="repository-prefix"
              placeholder="released/"
              i18n-placeholder
              [value]="declared.filter().prefix ?? ''"
              (input)="narrow('prefix', $event)"
            />
          </div>
          <div class="flex w-36 flex-col gap-1">
            <label hlmLabel for="repository-kind" i18n>Kind</label>
            <select
              hlmInput
              id="repository-kind"
              [value]="declared.filter().kind ?? ''"
              (change)="narrow('kind', $event)"
            >
              <option value="" i18n>Any</option>
              <option value="local" i18n>Local</option>
              <option value="remote" i18n>Remote</option>
              <option value="virtual" i18n>Virtual</option>
            </select>
          </div>
          <div class="flex w-36 flex-col gap-1">
            <label hlmLabel for="repository-ecosystem" i18n>Ecosystem</label>
            <select hlmInput id="repository-ecosystem" (change)="narrow('ecosystem', $event)">
              <option value="" i18n>Any</option>
              @for (offered of ecosystems; track offered) {
                <option [value]="offered" [selected]="offered === declared.filter().ecosystem">
                  {{ ecosystemSaid(offered) }}
                </option>
              }
            </select>
          </div>
          <div class="flex w-36 flex-col gap-1">
            <label hlmLabel for="repository-enforcement" i18n>Enforcement</label>
            <select
              hlmInput
              id="repository-enforcement"
              [value]="declared.filter().enforcement ?? ''"
              (change)="narrow('enforcement', $event)"
            >
              <option value="" i18n>Any</option>
              <option value="enabled" i18n>Enforced</option>
              <option value="disabled" i18n>Not enforced</option>
            </select>
          </div>
        </form>
        <vb-list-statement
          [statement]="declared.statement()"
          [refused]="declared.notKnown()"
          (clear)="declared.clear($event)"
        />
        @if (declared.refusal(); as refusal) {
          @if (declared.notKnown().length === 0) {
            <vb-refusal [problem]="refusal" />
          }
        }
        @if (declared.isReading()) {
          <div class="flex flex-col gap-2" aria-hidden="true">
            @for (row of placeholders; track row) {
              <hlm-skeleton class="h-10 w-full" />
            }
          </div>
        }
        @if (declared.repositories(); as repositories) {
          <div class="overflow-x-auto" role="region" aria-labelledby="repositories" tabindex="0">
            <table vbTable class="min-w-160">
              <thead vbTableHead>
                <tr>
                  <th vbHeaderCell scope="col" i18n>Name</th>
                  <th vbHeaderCell scope="col" class="w-30" i18n>Kind</th>
                  <th vbHeaderCell scope="col" class="w-30" i18n>Ecosystem</th>
                  <th vbHeaderCell scope="col" class="w-40" i18n>Enforcement</th>
                </tr>
              </thead>
              <tbody vbTableBody>
                @for (repository of repositories; track repository.name) {
                  <tr>
                    <td vbCell>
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
                      <vb-repository-source [repository]="repository" />
                    </td>
                    <td vbCell>{{ kindSaid(repository.kind) }}</td>
                    <td vbCell>{{ ecosystemSaid(repository.ecosystem) }}</td>
                    <td vbCell>
                      @if (repository.isEnforcementEnabled) {
                        <vb-sign name="signCheck" class="align-text-bottom" />&ngsp;<ng-container
                          i18n
                          >Enforced</ng-container
                        >
                      } @else {
                        <ng-container i18n>Not enforced</ng-container>
                      }
                    </td>
                  </tr>
                } @empty {
                  <tr>
                    <td vbCell colspan="4" class="text-muted-foreground" i18n>
                      No repository matches.
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
          @if (repositories.length === 0 && declared.isUnfiltered()) {
            <vb-works [steps]="unbuilt" class="ml-auto w-full max-w-140 max-sm:hidden" />
          }
        }
      }
    </section>
  `,
})
export class Repositories implements OnInit {
  protected readonly declared = inject(DeclaredRepositories);
  protected readonly placeholders = [1, 2, 3, 4];
  /** The five sides of the works, none built before a first repository. */
  protected readonly unbuilt = [false, false, false, false, false];
  protected readonly kindSaid = kindSaid;
  protected readonly ecosystemSaid = ecosystemSaid;
  protected readonly ecosystems = ECOSYSTEMS;

  /** The filters the address names, so a link can open the list narrowed. */
  readonly kind = input<string>();
  readonly ecosystem = input<string>();
  readonly enforcement = input<string>();
  readonly prefix = input<string>();

  constructor() {
    keepInAddress(this.declared.filter);
  }

  ngOnInit(): Promise<void> {
    return this.declared.load({
      kind: this.kind(),
      ecosystem: this.ecosystem(),
      enforcement: this.enforcement(),
      prefix: this.prefix(),
    });
  }

  protected narrow(filter: 'kind' | 'ecosystem' | 'enforcement' | 'prefix', event: Event) {
    const value = (event.target as HTMLInputElement | HTMLSelectElement).value;
    return this.declared.narrow({ [filter]: value });
  }
}
