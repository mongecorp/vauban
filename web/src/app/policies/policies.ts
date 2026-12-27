import { Clipboard } from '@angular/cdk/clipboard';
import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { RuleList } from './components/rule-list';
import { SaveDialog } from './components/save-dialog';
import { UndeclaredRepositories } from './components/undeclared-repositories';
import { PolicyDraft } from './policy-draft';
import { Snippet } from '@shared/snippet';
import { Page } from '@shared/page';

const NO_CRITICAL = `[[rules]]
id = "no-critical"
rule = { kind = "severity_threshold", minimum = "critical" }`;

/** Policies: the policy in force as rules and as text, a draft saved only once its consequence is shown. */
@Component({
  selector: 'vb-policies',
  imports: [
    Page,
    HlmButtonImports,
    Refusal,
    RouterLink,
    RuleList,
    SaveDialog,
    Snippet,
    UndeclaredRepositories,
  ],
  providers: [PolicyDraft],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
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
        @if (!policy.refusesVulnerabilities()) {
          <div class="bg-muted flex flex-col gap-2 rounded-md px-3 py-2 text-sm">
            <p i18n>
              No rule in force refuses an artefact for its vulnerabilities, not even a critical one.
            </p>
            @if (policy.canSave()) {
              <p i18n>
                To refuse those with a critical vulnerability, add this rule at the end of the
                policy’s text. Save… shows what it would refuse before you confirm.
              </p>
              <vb-snippet [text]="noCritical" names="the rule" i18n-names />
            }
          </div>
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
                <button #saving hlmBtn type="button" (click)="policy.preview()" i18n>Save…</button>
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
          (confirmed)="save()"
          (cancelled)="policy.dismiss()"
        />
      }
    </section>
  `,
})
export class Policies {
  private readonly clipboard = inject(Clipboard);

  protected readonly policy = inject(PolicyDraft);
  protected readonly noCritical = NO_CRITICAL;
  /** That the policy was saved, with the version it put in force where known; nothing before a save. */
  protected readonly savedSaid = computed(() => {
    const saved = this.isSaidAfterFocus() ? this.policy.saved() : undefined;
    if (!saved) {
      return '';
    }
    if (saved.isUnchanged) {
      return $localize`:@@policy.unchanged:Nothing to save: version ${saved.version}:version: stays in force.`;
    }
    return saved.version === undefined
      ? $localize`:@@policy.saved-unread:Policy saved.`
      : $localize`:@@policy.saved:Policy saved: version ${saved.version}:version: in force.`;
  });
  /** Whether focus is back on Save…, so that saying the save is not cut off by moving it. */
  private readonly isSaidAfterFocus = signal(false);
  private readonly saving = viewChild<ElementRef<HTMLButtonElement>>('saving');
  private readonly injector = inject(Injector);

  /** Saves the draft, puts focus back on Save…, and only then says the save. */
  protected async save(): Promise<void> {
    this.isSaidAfterFocus.set(false);
    await this.policy.save();
    if (this.policy.saved()) {
      afterNextRender(
        () => {
          this.saving()?.nativeElement.focus();
          this.isSaidAfterFocus.set(true);
        },
        { injector: this.injector },
      );
    }
  }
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
