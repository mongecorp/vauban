import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  input,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { InstallServiceAccounts } from '../install-service-accounts';

type Problem = components['schemas']['Problem'];
type ReachableView = components['schemas']['ReachableView'];
type ScopeEntry = components['schemas']['ScopeEntry'];
type ServiceAccountView = components['schemas']['ServiceAccountView'];

/** The expiries a token may be issued with, within the year the server allows. */
const EXPIRIES = [30, 90, 180, 365] as const;

/** Issues a token to one service account, narrowed if asked to some of what it is granted. */
@Component({
  selector: 'vb-issue-token',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports, Refusal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="issueForm" class="flex flex-col gap-4 rounded-md border p-4">
      <hlm-field>
        <label hlmFieldLabel for="service-token-name" i18n>Token name (required)</label>
        <input
          #tokenName
          hlmInput
          type="text"
          id="service-token-name"
          autocomplete="off"
          [formField]="issueForm.name"
        />
        @if (issueForm.name().touched()) {
          @for (error of issueForm.name().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="service-token-expiry" i18n>Expires (required)</label>
        <select
          hlmInput
          id="service-token-expiry"
          [formField]="issueForm.expiresInDays"
          [aria-describedby]="'service-token-expiry-hint'"
        >
          @for (days of expiries; track days) {
            <option [value]="days" i18n>{{ days }} days</option>
          }
        </select>
        <p id="service-token-expiry-hint" class="text-muted-foreground text-sm" i18n>
          A token must expire within a year.
        </p>
      </hlm-field>
      @if (reachable().length > 0) {
        <fieldset class="flex flex-col gap-2">
          <legend class="text-sm font-medium" i18n>Narrow it to (optional)</legend>
          @for (entry of choices(); track entry.repository + entry.action) {
            <div class="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                [id]="'service-scope-' + $index"
                [checked]="isChosen(entry)"
                (change)="toggle(entry)"
              />
              <label [for]="'service-scope-' + $index" i18n
                >{{ entry.action }} on {{ entry.repository }}</label
              >
            </div>
            @if (isImageWrite(entry)) {
              <p role="status" class="text-sm">
                @if (
                  isChosen(entry) && !isChosen({ repository: entry.repository, action: 'read' })
                ) {
                  <ng-container i18n>docker push also needs read on this repository.</ng-container>
                }
              </p>
            }
          }
          <p class="text-muted-foreground text-sm" i18n>
            Nothing ticked, the token reaches everything {{ account().name }} is granted.
          </p>
        </fieldset>
      } @else {
        <p class="text-sm" i18n>
          {{ account().name }} is granted nothing yet, so a token would reach nothing.
        </p>
      }
      <p class="font-medium" i18n>This token is shown once and never again.</p>
      <div class="flex gap-2">
        <button hlmBtn type="submit" [disabled]="issueForm().submitting()">
          @if (issueForm().submitting()) {
            <ng-container i18n>Issuing…</ng-container>
          } @else {
            <ng-container i18n>Issue token</ng-container>
          }
        </button>
        <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>Cancel</button>
      </div>
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </form>
  `,
})
export class IssueForm {
  private readonly install = inject(InstallServiceAccounts);
  private readonly tokenName = viewChild.required<ElementRef<HTMLInputElement>>('tokenName');

  public readonly account = input.required<ServiceAccountView>();
  /** What the account is granted, which a token may be narrowed to. */
  public readonly reachable = input.required<ReachableView[]>();
  /** The token is issued, and shown by whoever opened the form. */
  public readonly issued = output();
  public readonly cancelled = output();

  protected readonly expiries = EXPIRIES;
  protected readonly refusal = signal<Problem | undefined>(undefined);
  private readonly chosen = signal<ScopeEntry[]>([]);

  public readonly issueForm = form(
    signal({ name: '', expiresInDays: '90' }),
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`A name is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const { name, expiresInDays } = field().value();
          const scope = this.chosen();
          const issued = await this.install.issue(this.account(), {
            name,
            expiresInDays: Number(expiresInDays),
            ...(scope.length > 0 ? { scope } : {}),
          });
          this.refusal.set('problem' in issued ? issued.problem : undefined);
          if ('answer' in issued) {
            this.issued.emit();
          }
        },
      },
    },
  );

  constructor() {
    afterNextRender(() => this.tokenName().nativeElement.focus());
  }

  protected choices(): ScopeEntry[] {
    return this.reachable().flatMap(({ repository, actions }) =>
      actions.map((action) => ({ repository, action })),
    );
  }

  /** Whether this writes to an image repository, which `docker push` also has to read. */
  protected isImageWrite({ repository, action }: ScopeEntry): boolean {
    return (
      action === 'write' &&
      this.reachable().some(
        (reached) => reached.repository === repository && reached.ecosystem === 'oci',
      )
    );
  }

  protected isChosen(entry: ScopeEntry): boolean {
    return this.chosen().some((chosen) => isSame(chosen, entry));
  }

  protected toggle(entry: ScopeEntry) {
    this.chosen.update((chosen) =>
      this.isChosen(entry) ? chosen.filter((kept) => !isSame(kept, entry)) : [...chosen, entry],
    );
  }
}

function isSame(left: ScopeEntry, right: ScopeEntry): boolean {
  return left.repository === right.repository && left.action === right.action;
}
