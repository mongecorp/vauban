import { DatePipe, formatDate } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  LOCALE_ID,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { Toasts } from '@core/toasts/toasts';
import { Confirmation } from '@shared/confirmation';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { Factor, OwnFactors } from '../own-factors.service';
import { Refusal } from '@shared/refusal';
import { Sending } from '@shared/sending';
import {
  removalOutcome,
  removeConsequence,
  removeQuestion,
  removeSaid,
  renamedSaid,
  renameSaid,
} from '../words';

type Problem = components['schemas']['Problem'];

const ENROLLED_AT = 'yyyy-MM-dd HH:mm';

/** One enrolled factor: its name, when it was enrolled, and the rename and remove it offers. */
@Component({
  selector: 'vb-factor-row',
  imports: [
    Confirmation,
    DatePipe,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    Refusal,
    Sending,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-wrap items-center gap-3 py-3">
      <div class="flex flex-col">
        <span class="font-medium">{{ label() }}</span>
        <span class="text-muted-foreground text-sm" i18n>
          enrolled {{ factor().enrolledAt * 1000 | date: enrolledAt : 'UTC' }} UTC
        </span>
      </div>
      @if (!isRenaming()) {
        <button
          #renameButton
          hlmBtn
          variant="ghost"
          size="sm"
          type="button"
          class="ml-auto"
          [attr.aria-label]="said.rename(label())"
          (click)="isRenaming.set(true)"
          i18n
        >
          Rename
        </button>
        <button
          hlmBtn
          variant="outline"
          size="sm"
          type="button"
          [attr.aria-label]="said.remove(label())"
          (click)="isAskingToRemove.set(true)"
          i18n
        >
          Remove…
        </button>
        <vb-confirmation
          [question]="said.removeQuestion(label())"
          [consequence]="said.removeConsequence(isLast())"
          action="Remove"
          i18n-action
          [isAsking]="isAskingToRemove()"
          (confirmed)="remove()"
          (cancelled)="isAskingToRemove.set(false)"
        />
      }
    </div>
    @if (isRenaming()) {
      <form [formRoot]="nameForm" class="flex flex-wrap items-end gap-2 pb-3">
        <hlm-field class="min-w-48 flex-1">
          <label hlmFieldLabel [for]="'name-' + factor().id" i18n>
            New name for {{ label() }} (required)
          </label>
          <input hlmInput type="text" [id]="'name-' + factor().id" [formField]="nameForm.name" />
          @if (nameForm.name().touched()) {
            @for (error of nameForm.name().errors(); track error) {
              <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
            }
          }
        </hlm-field>
        <button hlmBtn size="sm" type="submit" [vbSending]="nameForm().submitting()">
          @if (nameForm().submitting()) {
            <ng-container i18n="@@second-factor.saving">Saving…</ng-container>
          } @else {
            <ng-container i18n>Save</ng-container>
          }
        </button>
        <button hlmBtn variant="ghost" size="sm" type="button" (click)="isRenaming.set(false)" i18n>
          Cancel
        </button>
      </form>
    }
    @if (refusal(); as refusal) {
      <vb-refusal class="block px-3 pb-3" [problem]="refusal" />
    }
  `,
})
export class FactorRow {
  private readonly own = inject(OwnFactors);
  private readonly locale = inject(LOCALE_ID);
  private readonly toasts = inject(Toasts);

  public readonly factor = input.required<Factor>();
  /** The kind of factor, which names it until it has a name of its own. */
  public readonly kind = input.required<string>();
  /** What focus moves to once the factor is removed, and its row with it. */
  public readonly leavesFocusTo = input.required<HTMLElement>();

  private readonly renameButton = viewChild<ElementRef<HTMLElement>>('renameButton');

  protected readonly enrolledAt = ENROLLED_AT;
  protected readonly label = computed(() => this.factor().name ?? this.kind());
  protected readonly isRenaming = signal(false);
  protected readonly isAskingToRemove = signal(false);
  protected readonly isLast = computed(() => {
    const factors = this.own.factors();
    return (factors?.totp.length ?? 0) + (factors?.passkeys.length ?? 0) === 1;
  });
  protected readonly said = {
    rename: renameSaid,
    remove: removeSaid,
    removeQuestion,
    removeConsequence,
  };
  protected readonly refusal = signal<Problem | undefined>(undefined);

  public readonly nameForm = form(
    signal({ name: '' }),
    (schemaPath) => required(schemaPath.name, { message: $localize`A name is required.` }),
    {
      submission: {
        action: async (field) => {
          const label = this.label();
          const { name } = field().value();
          const refusal = await this.own.rename(this.factor(), name);
          this.refusal.set(refusal);
          this.isRenaming.set(refusal !== undefined);
          if (!refusal) {
            this.toasts.done(renamedSaid(label, name), () =>
              this.renameButton()?.nativeElement.focus(),
            );
          }
        },
      },
    },
  );

  protected async remove() {
    this.isAskingToRemove.set(false);
    const outcome = removalOutcome(this.label());
    const next = this.leavesFocusTo();
    this.toasts.settle(await this.own.remove(this.factor(), this.change()), outcome, () =>
      next.focus(),
    );
  }

  private change(): string {
    const factor = this.factor();
    if (factor.name) {
      return $localize`To remove ${factor.name}:name:.`;
    }
    const enrolled = formatDate(factor.enrolledAt * 1000, ENROLLED_AT, this.locale, 'UTC');
    const kind = this.kind().toLowerCase();
    return $localize`To remove the ${kind}:kind: enrolled ${enrolled}:enrolled: UTC.`;
  }
}
