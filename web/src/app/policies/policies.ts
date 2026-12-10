import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { RuleList } from './components/rule-list';
import { SaveDialog } from './components/save-dialog';
import { PolicyDraft } from './policy-draft';

/** Policies: the policy in force as rules and as text, a draft saved only once its consequence is shown. */
@Component({
  selector: 'vb-policies',
  imports: [HlmButtonImports, Refusal, RouterLink, RuleList, SaveDialog],
  providers: [PolicyDraft],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Policies</h1>
        @if (policy.inForce(); as inForce) {
          <p class="text-muted-foreground text-sm" i18n>Version {{ inForce.version }} in force.</p>
        }
        @if (for(); as repository) {
          <a
            class="text-sm underline"
            [routerLink]="'/supply/repositories/' + repository"
            [queryParams]="{ preview: 'enforcement' }"
            i18n
            >Back to the enforcement preview of {{ repository }}</a
          >
        }
      </header>
      @if (policy.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (policy.inForce()) {
        <div class="grid gap-6 lg:grid-cols-2">
          <section aria-labelledby="rules" class="flex flex-col gap-2">
            <h2 id="rules" class="text-muted-foreground text-xs font-semibold uppercase">
              @if (policy.impact()) {
                <ng-container i18n>Rules of this draft</ng-container>
              } @else {
                <ng-container i18n>Rules in force</ng-container>
              }
            </h2>
            <vb-rule-list [rules]="policy.rules()" />
          </section>
          <section class="flex flex-col gap-2">
            <label
              id="policy-text"
              for="policy-text-pane"
              class="text-muted-foreground text-xs font-semibold uppercase"
              i18n
            >
              Policy as text
            </label>
            <textarea
              id="policy-text-pane"
              class="border-input bg-background min-h-96 rounded-md border p-3 font-mono text-sm"
              spellcheck="false"
              [readOnly]="!policy.canSave()"
              [value]="policy.draft()"
              (input)="policy.edit($any($event.target).value)"
              (keydown.escape)="$any($event.target).blur()"
            ></textarea>
            <p class="text-muted-foreground text-xs" i18n>Escape leaves the text.</p>
            @if (policy.canSave()) {
              <button hlmBtn type="button" class="self-start" (click)="policy.preview()" i18n>
                Save…
              </button>
            }
          </section>
        </div>
        <vb-save-dialog
          [impact]="policy.impact()"
          [refusal]="policy.saveRefusal()"
          (confirmed)="policy.save()"
          (cancelled)="policy.dismiss()"
        />
      }
    </section>
  `,
})
export class Policies {
  protected readonly policy = inject(PolicyDraft);

  /** The repository whose enforcement preview the person came from to adjust the policy. */
  readonly for = input<string>();

  constructor() {
    void this.policy.load();
  }
}
