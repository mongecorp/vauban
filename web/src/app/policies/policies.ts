import { Clipboard } from '@angular/cdk/clipboard';
import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { Toasts } from '@core/toasts/toasts';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { RuleList } from './components/rule-list';
import { SaveDialog } from './components/save-dialog';
import { UndeclaredRepositories } from './components/undeclared-repositories';
import { PolicyDraft, SavedPolicy } from './policy-draft';
import { Snippet } from '@shared/snippet';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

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
    Sending,
  ],
  providers: [PolicyDraft],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Policies</h1>
        @if (policy.inForce(); as inForce) {
          <p class="text-muted-foreground text-sm" i18n>Version {{ inForce.version }} in force.</p>
        }
        @if (for(); as repository) {
          <a
            class="text-sm underline"
            [routerLink]="'/repositories/' + repository"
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
          <section aria-labelledby="rules" class="flex flex-col gap-3">
            <h2 id="rules" class="section-title">
              @if (policy.impact()) {
                <ng-container i18n>Rules of this draft</ng-container>
              } @else {
                <ng-container i18n>Rules in force</ng-container>
              }
            </h2>
            <vb-undeclared-repositories [names]="policy.undeclaredRepositories()" />
            <vb-rule-list [rules]="policy.rules()" />
          </section>
          <section class="flex flex-col gap-3">
            <label id="policy-text" for="policy-text-pane" class="section-title" i18n>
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
                <button
                  #saving
                  hlmBtn
                  type="button"
                  [vbSending]="inFlight.has('preview')"
                  (click)="inFlight.once('preview', () => policy.preview())"
                  i18n
                >
                  Save…
                </button>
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
          [isSaving]="inFlight.has('save')"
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
  protected readonly inFlight = new InFlight();
  protected readonly noCritical = NO_CRITICAL;
  private readonly saving = viewChild<ElementRef<HTMLButtonElement>>('saving');
  private readonly toasts = inject(Toasts);

  /** Saves the draft, puts focus back on Save…, and only then says the save. */
  protected async save(): Promise<void> {
    const saved = await this.inFlight.once('save', () => this.policy.save());
    if (saved) {
      this.toasts.done(savedSaid(saved), () => this.saving()?.nativeElement.focus());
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

/** That the policy was saved, with the version it put in force where known. */
function savedSaid(saved: SavedPolicy): string {
  if (saved.isUnchanged) {
    return $localize`:@@policy.unchanged:Nothing to save: version ${saved.version}:version: stays in force.`;
  }
  return saved.version === undefined
    ? $localize`:@@policy.saved-unread:Policy saved.`
    : $localize`:@@policy.saved:Policy saved: version ${saved.version}:version: in force.`;
}
