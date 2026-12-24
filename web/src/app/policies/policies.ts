import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { RuleList } from './components/rule-list';
import { SaveDialog } from './components/save-dialog';
import { UndeclaredRepositories } from './components/undeclared-repositories';
import { PolicyDraft } from './policy-draft';

/** Policies: the policy in force as rules and as text, a draft saved only once its consequence is shown. */
@Component({
  selector: 'vb-policies',
  imports: [HlmButtonImports, Refusal, RouterLink, RuleList, SaveDialog, UndeclaredRepositories],
  providers: [PolicyDraft],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Policies</h1>
        @if (policy.inForce(); as inForce) {
          <p class="text-muted-foreground text-sm" i18n>Version {{ inForce.version }} in force.</p>
        }
        <p role="status" class="text-sm">{{ savedSaid() }}</p>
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
        @if (!policy.canSave()) {
          <p class="bg-muted rounded-md px-3 py-2 text-sm" i18n>
            Read-only: only the install’s administrator can change the policy.
          </p>
        }
        <div class="grid gap-6 lg:grid-cols-2">
          <section aria-labelledby="rules" class="flex flex-col gap-2">
            <h2 id="rules" class="text-muted-foreground text-xs font-semibold uppercase">
              @if (policy.impact()) {
                <ng-container i18n>Rules of this draft</ng-container>
              } @else {
                <ng-container i18n>Rules in force</ng-container>
              }
            </h2>
            <vb-undeclared-repositories [names]="policy.undeclaredRepositories()" />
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
              class="border-input min-h-96 rounded-md border p-3 font-mono text-sm"
              [class.bg-background]="policy.canSave()"
              [class.bg-muted]="!policy.canSave()"
              spellcheck="false"
              [readOnly]="!policy.canSave()"
              [value]="policy.draft()"
              (input)="policy.edit($any($event.target).value)"
              (keydown.escape)="$any($event.target).blur()"
            ></textarea>
            <p class="text-muted-foreground text-xs" i18n>Escape leaves the text.</p>
            @if (policy.draftRefusal(); as refusal) {
              <vb-refusal [problem]="refusal" />
              <p class="bg-muted rounded-md px-3 py-2 text-sm" i18n>
                The rules shown are the version in force. Your text is kept as typed.
              </p>
            }
            <div class="flex flex-wrap items-center gap-3">
              @if (policy.canSave()) {
                <button hlmBtn type="button" (click)="policy.preview()" i18n>Save…</button>
              }
              <button hlmBtn variant="outline" type="button" (click)="copy()" i18n>
                Copy the policy
              </button>
              <p role="status" class="text-muted-foreground text-sm">
                @if (hasCopied()) {
                  <ng-container i18n>Copied the policy.</ng-container>
                }
              </p>
            </div>
          </section>
        </div>
        <vb-save-dialog
          [impact]="policy.impact()"
          [refusal]="policy.saveRefusal()"
          [stoppedBy]="policy.stoppedBy()"
          (confirmed)="policy.save()"
          (cancelled)="policy.dismiss()"
        />
      }
    </section>
  `,
})
export class Policies {
  private readonly clipboard = inject(Clipboard);

  protected readonly policy = inject(PolicyDraft);
  /** That the policy was saved, with the version it put in force where known; nothing before a save. */
  protected readonly savedSaid = computed(() => {
    const saved = this.policy.saved();
    if (!saved) {
      return '';
    }
    return saved.version === undefined
      ? $localize`:@@policy.saved-unread:Policy saved.`
      : $localize`:@@policy.saved:Policy saved: version ${saved.version}:version: in force.`;
  });
  protected readonly hasCopied = signal(false);

  /** The repository whose enforcement preview the person came from to adjust the policy. */
  readonly for = input<string>();

  constructor() {
    void this.policy.load();
  }

  protected copy() {
    this.hasCopied.set(this.clipboard.copy(this.policy.draft()));
  }
}
